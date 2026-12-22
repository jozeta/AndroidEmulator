//! The per-app redirect's firewall rules on a Research device (F21, spec
//! D21.3 to D21.6 and D21.9), run as root:
//!
//! - **IPv4 (`iptables -t nat`):** an own chain `AEMU_REDIR` hooked into nat
//!   `OUTPUT` (checked with `-C` before `-I`, never stacked). Per redirected
//!   app uid `U`, five rules, each matched on `-m owner --uid-owner U`: the
//!   emulator's own network `10.0.2.0/24` and loopback return first (the
//!   proxy's own path and DNS stay direct), TCP 443 and 80 are sent with
//!   `DNAT` to `10.0.2.2` (the host's loopback inside the emulator) on `U`'s
//!   own transparent ports, and a last `RETURN` for other TCP ports counts
//!   their connections (nat rules see only a connection's first packet).
//! - **IPv6 (`ip6tables`, filter):** an own chain `AEMU_REDIR6` hooked into
//!   `OUTPUT` refuses `U`'s TCP to 443 and 80 with a reset, so the app falls
//!   back to IPv4.
//!
//! Every script is fixed text. Its only arguments are numbers checked here
//! ([`redirect_on_args`]) and checked again by the script (digits only).
//! Nothing from the device or the user reaches a script. The rules live in
//! the kernel: a reboot removes them, a snapshot may bring old ones back,
//! which the device-up sweep removes.
//!
//! The probe, counter and process outputs are device text: they are read by
//! bounded parsers that never panic.

use crate::netquic::EPHEMERAL_PORTS;
use std::fmt;

/// The lowest and highest app uid of Android's user 0 (`AID_APP_START` to
/// `AID_APP_END`): the only uids the redirect takes (D21.3).
pub const REDIR_UIDS: (u32, u32) = (10_000, 19_999);

/// The probe (D21.9): whether the nat table, `DNAT` and the `owner` match
/// (for `iptables` and `ip6tables`) work, tried on a scratch chain
/// `AEMU_RPROBE` that is removed again. Prints one line, `aemu-redir-probe:`
/// then `ok` or the first missing piece (`nat`, `dnat`, `owner`).
pub const REDIR_PROBE_SH: &str = r#"[ "$(id -u)" = 0 ] || { echo "not root" >&2; exit 1; }
c=AEMU_RPROBE
iptables -w -t nat -L OUTPUT -n >/dev/null 2>&1 || { echo "aemu-redir-probe: nat"; exit 0; }
iptables -w -t nat -N $c 2>/dev/null
iptables -w -t nat -F $c 2>/dev/null
r=ok
iptables -w -t nat -A $c -p tcp --dport 9 -j DNAT --to-destination 10.0.2.2:9 2>/dev/null || r=dnat
if [ $r = ok ]; then
  iptables -w -t nat -A $c -m owner --uid-owner 0 -j RETURN 2>/dev/null || r=owner
fi
iptables -w -t nat -F $c 2>/dev/null
iptables -w -t nat -X $c 2>/dev/null
if [ $r = ok ]; then
  ip6tables -w -N $c 2>/dev/null
  ip6tables -w -A $c -m owner --uid-owner 0 -j RETURN 2>/dev/null || r=owner
  ip6tables -w -F $c 2>/dev/null
  ip6tables -w -X $c 2>/dev/null
fi
echo "aemu-redir-probe: $r""#;

/// The rules for uid `$1`: the chains and hooks (idempotent); any rule of
/// the uid already in `AEMU_REDIR` (an earlier pair's ports) is deleted
/// first, from the chain's own listing; then each rule is checked with
/// `-C` before it is appended, and the listing must then hold exactly the
/// uid's five rules (a stale one that stayed would win). `$2` is the uid's TLS port
/// and `$3` its HTTP port. Exits non-zero, naming the table on stderr, when
/// anything can't be added.
pub const REDIR_ON_SH: &str = r#"[ "$(id -u)" = 0 ] || { echo "not root" >&2; exit 1; }
for a in "$1" "$2" "$3"; do case "$a" in ''|*[!0-9]*) echo "not a number" >&2; exit 2 ;; esac; done
fail() { echo "$1" >&2; exit 1; }
set -f
u=$1
mine() { case " $1 " in *" --uid-owner $u "*) return 0 ;; esac; return 1; }
iptables -w -t nat -N AEMU_REDIR 2>/dev/null
l=$(iptables -w -t nat -S AEMU_REDIR 2>/dev/null)
printf '%s\n' "$l" | while read -r a c rest; do
  if [ "$a" = -A ] && [ "$c" = AEMU_REDIR ] && mine "$rest"; then iptables -w -t nat -D AEMU_REDIR $rest; fi
done
iptables -w -t nat -C OUTPUT -j AEMU_REDIR 2>/dev/null ||
  iptables -w -t nat -I OUTPUT -j AEMU_REDIR || fail "iptables: the chain can't be hooked into OUTPUT"
for r in "-d 10.0.2.0/24 -j RETURN" "-d 127.0.0.0/8 -j RETURN" \
  "-p tcp --dport 443 -j DNAT --to-destination 10.0.2.2:$2" \
  "-p tcp --dport 80 -j DNAT --to-destination 10.0.2.2:$3" "-p tcp -j RETURN"; do
  iptables -w -t nat -C AEMU_REDIR -m owner --uid-owner $u $r 2>/dev/null ||
    iptables -w -t nat -A AEMU_REDIR -m owner --uid-owner $u $r || fail "iptables: a rule can't be added"
done
c=$(iptables -w -t nat -S AEMU_REDIR 2>/dev/null | while read -r a c rest; do
  if [ "$a" = -A ] && mine "$rest"; then echo x; fi
done | wc -l)
[ $((c)) -eq 5 ] || fail "iptables: an earlier rule of the app is still there"
ip6tables -w -N AEMU_REDIR6 2>/dev/null
ip6tables -w -C OUTPUT -j AEMU_REDIR6 2>/dev/null ||
  ip6tables -w -I OUTPUT -j AEMU_REDIR6 || fail "ip6tables: the chain can't be hooked into OUTPUT"
for p in 443 80; do
  ip6tables -w -C AEMU_REDIR6 -m owner --uid-owner $u -p tcp --dport $p -j REJECT --reject-with tcp-reset 2>/dev/null ||
    ip6tables -w -A AEMU_REDIR6 -m owner --uid-owner $u -p tcp --dport $p -j REJECT --reject-with tcp-reset ||
    fail "ip6tables: a rule can't be added"
done"#;

/// Removes uid `$1`'s rules. The IPv4 rules are found in the chain's own
/// listing (`-S`: the `DNAT` rules carry the ports, which the script isn't
/// told) and deleted one by one; the fixed ones are then checked with
/// `-C`, and the listing again holds no rule of the uid. The IPv6 rules are
/// deleted (every copy, at most 8) and checked with `-C`. A chain is
/// unhooked (every copy, at most 8) and removed only when its listing
/// worked and shows it empty, as the QUIC block's removal does. Exits non-zero, naming the table, when a
/// rule of the uid or a hook of an empty chain stays.
pub const REDIR_OFF_SH: &str = r#"[ "$(id -u)" = 0 ] || { echo "not root" >&2; exit 1; }
case "$1" in ''|*[!0-9]*) echo "not a number" >&2; exit 2 ;; esac
fail() { echo "$1" >&2; exit 1; }
set -f
u=$1
mine() { case " $1 " in *" --uid-owner $u "*) return 0 ;; esac; return 1; }
l=$(iptables -w -t nat -S AEMU_REDIR 2>/dev/null)
printf '%s\n' "$l" | while read -r a c rest; do
  if [ "$a" = -A ] && [ "$c" = AEMU_REDIR ] && mine "$rest"; then iptables -w -t nat -D AEMU_REDIR $rest; fi
done
for r in "-d 10.0.2.0/24 -j RETURN" "-d 127.0.0.0/8 -j RETURN" "-p tcp -j RETURN"; do
  if iptables -w -t nat -C AEMU_REDIR -m owner --uid-owner $u $r 2>/dev/null; then fail "iptables: a rule of the app is still there"; fi
done
n=-1
if l=$(iptables -w -t nat -S AEMU_REDIR 2>/dev/null) && printf '%s\n' "$l" | grep -qx -- '-N AEMU_REDIR'; then
  n=0
  for x in $(printf '%s\n' "$l" | while read -r a c rest; do
    if [ "$a" = -A ]; then if mine "$rest"; then echo mine; else echo other; fi; fi
  done); do
    [ "$x" = mine ] && fail "iptables: a rule of the app is still there"
    n=$((n + 1))
  done
fi
if [ "$n" = 0 ]; then
  k=0
  while [ "$k" -lt 8 ] && iptables -w -t nat -D OUTPUT -j AEMU_REDIR 2>/dev/null; do k=$((k + 1)); done
  iptables -w -t nat -X AEMU_REDIR 2>/dev/null
  if iptables -w -t nat -C OUTPUT -j AEMU_REDIR 2>/dev/null; then fail "iptables: the chain is still hooked into OUTPUT"; fi
fi
for p in 443 80; do
  k=0
  while [ "$k" -lt 8 ] && ip6tables -w -D AEMU_REDIR6 -m owner --uid-owner $u -p tcp --dport $p -j REJECT --reject-with tcp-reset 2>/dev/null; do k=$((k + 1)); done
  if ip6tables -w -C AEMU_REDIR6 -m owner --uid-owner $u -p tcp --dport $p -j REJECT --reject-with tcp-reset 2>/dev/null; then fail "ip6tables: a rule of the app is still there"; fi
done
if l=$(ip6tables -w -S AEMU_REDIR6 2>/dev/null) && printf '%s\n' "$l" | grep -qx -- '-N AEMU_REDIR6' &&
  ! printf '%s\n' "$l" | grep -q '^-A '; then
  k=0
  while [ "$k" -lt 8 ] && ip6tables -w -D OUTPUT -j AEMU_REDIR6 2>/dev/null; do k=$((k + 1)); done
  ip6tables -w -X AEMU_REDIR6 2>/dev/null
  if ip6tables -w -C OUTPUT -j AEMU_REDIR6 2>/dev/null; then fail "ip6tables: the chain is still hooked into OUTPUT"; fi
fi
exit 0"#;

/// Removes both chains, every hook of them (at most 8 each) and the probe's
/// scratch chain: at device-up and when the per-uid removal failed. What
/// isn't there is fine; only a hook that stays is an error.
pub const REDIR_SWEEP_SH: &str = r#"[ "$(id -u)" = 0 ] || { echo "not root" >&2; exit 1; }
fail() { echo "$1" >&2; exit 1; }
k=0
while [ "$k" -lt 8 ] && iptables -w -t nat -D OUTPUT -j AEMU_REDIR 2>/dev/null; do k=$((k + 1)); done
iptables -w -t nat -F AEMU_REDIR 2>/dev/null
iptables -w -t nat -X AEMU_REDIR 2>/dev/null
iptables -w -t nat -F AEMU_RPROBE 2>/dev/null
iptables -w -t nat -X AEMU_RPROBE 2>/dev/null
if iptables -w -t nat -C OUTPUT -j AEMU_REDIR 2>/dev/null; then fail "iptables: the chain is still hooked into OUTPUT"; fi
k=0
while [ "$k" -lt 8 ] && ip6tables -w -D OUTPUT -j AEMU_REDIR6 2>/dev/null; do k=$((k + 1)); done
ip6tables -w -F AEMU_REDIR6 2>/dev/null
ip6tables -w -X AEMU_REDIR6 2>/dev/null
ip6tables -w -F AEMU_RPROBE 2>/dev/null
ip6tables -w -X AEMU_RPROBE 2>/dev/null
if ip6tables -w -C OUTPUT -j AEMU_REDIR6 2>/dev/null; then fail "ip6tables: the chain is still hooked into OUTPUT"; fi
exit 0"#;

/// The chain's counters (D21.4): `iptables -t nat -L AEMU_REDIR -v -x -n`,
/// read by [`parse_other_ports`].
pub const REDIR_COUNT_SH: &str = r#"iptables -w -t nat -L AEMU_REDIR -v -x -n 2>/dev/null; exit 0"#;

/// How many processes run as uid `$1` (their `Uid:` line's real uid), as
/// `aemu-redir-alive: <n>`: the app-stop check (D21.6), which sees every
/// process of the uid (`:remote` processes and the other packages of a
/// shared uid too), not only the one named like the package.
pub const REDIR_ALIVE_SH: &str = r#"case "$1" in ''|*[!0-9]*) echo "not a number" >&2; exit 2 ;; esac
n=$(grep -lE "^Uid:[[:space:]]+$1[[:space:]]" /proc/[0-9]*/status 2>/dev/null | wc -l)
echo "aemu-redir-alive: $n""#;

/// `$0` of the scripts.
const NAME: &str = "aemu-redir";

/// Why [`redirect_on_args`] refused its numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirError {
    /// The uid isn't an app uid of user 0 (10000 to 19999).
    Uid,
    /// A port isn't in the ephemeral range our listeners bind in.
    Port,
}

impl fmt::Display for RedirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RedirError::Uid => "the app's user id isn't one of user 0's app ids",
            RedirError::Port => "a listener port is outside the ephemeral range",
        })
    }
}

impl std::error::Error for RedirError {}

fn script_args(script: &str, args: &[String]) -> Vec<String> {
    let mut v = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        NAME.to_owned(),
    ];
    v.extend(args.iter().cloned());
    v
}

fn check_uid(uid: u32) -> Result<(), RedirError> {
    if (REDIR_UIDS.0..=REDIR_UIDS.1).contains(&uid) {
        Ok(())
    } else {
        Err(RedirError::Uid)
    }
}

fn check_port(port: u16) -> Result<(), RedirError> {
    if (EPHEMERAL_PORTS.0..=EPHEMERAL_PORTS.1).contains(&port) {
        Ok(())
    } else {
        Err(RedirError::Port)
    }
}

/// The device words (one line through `device_argv`, run as root) that add
/// uid `uid`'s rules, pointing at its pair `tls_port` (443) and `http_port`
/// (80). The uid must be one of user 0's app uids and both ports in
/// [`EPHEMERAL_PORTS`].
pub fn redirect_on_args(
    uid: u32,
    tls_port: u16,
    http_port: u16,
) -> Result<Vec<String>, RedirError> {
    check_uid(uid)?;
    check_port(tls_port)?;
    check_port(http_port)?;
    Ok(script_args(
        REDIR_ON_SH,
        &[uid.to_string(), tls_port.to_string(), http_port.to_string()],
    ))
}

/// The device words that remove uid `uid`'s rules (see [`REDIR_OFF_SH`]).
pub fn redirect_off_args(uid: u32) -> Result<Vec<String>, RedirError> {
    check_uid(uid)?;
    Ok(script_args(REDIR_OFF_SH, &[uid.to_string()]))
}

/// The device words that remove every rule and chain of ours.
pub fn redirect_sweep_args() -> Vec<String> {
    script_args(REDIR_SWEEP_SH, &[])
}

/// The device words of the probe (see [`parse_probe`]).
pub fn redirect_probe_args() -> Vec<String> {
    script_args(REDIR_PROBE_SH, &[])
}

/// The device words that list the counters (see [`parse_other_ports`]).
pub fn redirect_count_args() -> Vec<String> {
    script_args(REDIR_COUNT_SH, &[])
}

/// The device words that count uid `uid`'s processes (see [`parse_alive`]).
pub fn redirect_alive_args(uid: u32) -> Result<Vec<String>, RedirError> {
    check_uid(uid)?;
    Ok(script_args(REDIR_ALIVE_SH, &[uid.to_string()]))
}

/// What the probe found missing (D21.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirMissing {
    /// No nat table.
    NatTable,
    /// No `DNAT` target.
    Dnat,
    /// No `owner` match (`xt_owner`), for IPv4 or IPv6.
    OwnerMatch,
    /// The answer wasn't understood: nothing is assumed to work.
    Unreadable,
}

impl RedirMissing {
    /// The reason, named for the user.
    pub fn text(self) -> &'static str {
        match self {
            RedirMissing::NatTable => "This device's kernel has no nat table",
            RedirMissing::Dnat => "This device's kernel has no `DNAT` target",
            RedirMissing::OwnerMatch => "This device's kernel has no `owner` match",
            RedirMissing::Unreadable => {
                "The device's answer to the firewall check wasn't understood"
            }
        }
    }
}

/// The most lines of device output any parser here reads.
pub const MAX_REDIR_LINES: usize = 4_096;
/// Longer lines are skipped.
const MAX_LINE: usize = 1_024;

/// The lines of `out` a parser reads: at most [`MAX_REDIR_LINES`], each at
/// most [`MAX_LINE`] bytes (longer ones skipped).
fn lines(out: &str) -> impl Iterator<Item = &str> {
    out.lines()
        .take(MAX_REDIR_LINES)
        .filter(|l| l.len() <= MAX_LINE)
        .map(|l| l.trim_end_matches('\r'))
}

/// The probe's answer: `Ok` only for exactly one `aemu-redir-probe: ok`
/// line; anything not understood is [`RedirMissing::Unreadable`].
pub fn parse_probe(out: &str) -> Result<(), RedirMissing> {
    let mut found = None;
    for line in lines(out) {
        let Some(word) = line.strip_prefix("aemu-redir-probe: ") else {
            continue;
        };
        let this = match word {
            "ok" => Ok(()),
            "nat" => Err(RedirMissing::NatTable),
            "dnat" => Err(RedirMissing::Dnat),
            "owner" => Err(RedirMissing::OwnerMatch),
            _ => Err(RedirMissing::Unreadable),
        };
        if found.is_some() {
            return Err(RedirMissing::Unreadable);
        }
        found = Some(this);
    }
    found.unwrap_or(Err(RedirMissing::Unreadable))
}

/// The connections uid `uid` made to TCP ports other than 80 and 443 (its
/// counting rule's packet count; nat rules count a connection's first
/// packet only), from the `-L AEMU_REDIR -v -x -n` listing. `None` unless
/// exactly one such rule is listed for the uid.
pub fn parse_other_ports(out: &str, uid: u32) -> Option<u64> {
    let want = uid.to_string();
    let mut found = None;
    for line in lines(out) {
        let w: Vec<&str> = line.split_whitespace().take(16).collect();
        // pkts bytes target prot opt in out source destination, then the
        // matches: exactly `owner UID match <uid>` for the counting rule.
        let [
            pkts,
            _bytes,
            target,
            prot,
            _opt,
            _in,
            _out,
            _src,
            dst,
            m1,
            m2,
            m3,
            id,
        ] = w[..]
        else {
            continue;
        };
        let counting = target == "RETURN"
            && matches!(prot, "tcp" | "6")
            && dst == "0.0.0.0/0"
            && [m1, m2, m3] == ["owner", "UID", "match"]
            && id == want;
        if !counting {
            continue;
        }
        if found.is_some() || pkts.len() > 20 || !pkts.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        found = Some(pkts.parse::<u64>().ok()?);
    }
    found
}

/// How many processes of the uid run (from [`REDIR_ALIVE_SH`]); `None`
/// unless exactly one `aemu-redir-alive: <n>` line is there.
pub fn parse_alive(out: &str) -> Option<u32> {
    let mut found = None;
    for line in lines(out) {
        let Some(n) = line.strip_prefix("aemu-redir-alive: ") else {
            continue;
        };
        let n = n.trim();
        if found.is_some() || n.is_empty() || n.len() > 9 || !n.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        found = Some(n.parse().ok()?);
    }
    found
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netquic::HOST_V4 as RULE_HOST;
    #[cfg(unix)]
    use crate::netquic::tests::{fake_bin, run, table_of};

    const U: u32 = 10_123;

    #[test]
    fn on_args_numeric_only_and_ranges_checked() {
        assert!(redirect_on_args(10_123, 50_000, 50_001).is_ok());
        assert!(redirect_on_args(1_000, 50_000, 50_001).is_err());
        assert!(redirect_on_args(10_123, 8_080, 50_001).is_err());
        assert_eq!(
            redirect_on_args(9_999, 50_000, 50_001),
            Err(RedirError::Uid)
        );
        assert_eq!(
            redirect_on_args(20_000, 50_000, 50_001),
            Err(RedirError::Uid)
        );
        assert_eq!(
            redirect_on_args(1_010_123, 50_000, 50_001),
            Err(RedirError::Uid)
        );
        assert_eq!(
            redirect_on_args(10_000, 49_152, 65_535).map(|v| v.len()),
            Ok(7)
        );
        assert_eq!(
            redirect_on_args(19_999, 50_000, 49_151),
            Err(RedirError::Port)
        );
        let a = redirect_on_args(U, 50_000, 50_001).unwrap();
        assert_eq!(a[..2], ["sh", "-c"]);
        assert_eq!(a[2], REDIR_ON_SH);
        assert_eq!(a[3..], ["aemu-redir", "10123", "50000", "50001"]);
        assert!(redirect_off_args(999).is_err());
        assert!(redirect_alive_args(0).is_err());
        assert_eq!(redirect_off_args(U).unwrap()[4..], ["10123"]);
        assert_eq!(redirect_sweep_args().len(), 4);
        assert_eq!(redirect_probe_args().len(), 4);
        assert_eq!(redirect_count_args().len(), 4);
    }

    #[test]
    fn script_checks_before_insert_and_returns_host_alias_first() {
        let s = REDIR_ON_SH;
        assert!(
            s.find("-C OUTPUT -j AEMU_REDIR").unwrap() < s.find("-I OUTPUT -j AEMU_REDIR").unwrap()
        );
        assert!(s.find("10.0.2.0/24 -j RETURN").unwrap() < s.find("DNAT").unwrap());
        assert!(s.find("127.0.0.0/8 -j RETURN").unwrap() < s.find("DNAT").unwrap());
        assert!(s.contains("--reject-with tcp-reset"));
        assert!(s.contains(&format!("--to-destination {RULE_HOST}:$2")));
        assert!(s.contains(&format!("--to-destination {RULE_HOST}:$3")));
        assert_eq!(RULE_HOST, "10.0.2.2");
        // Each rule is checked before it is appended.
        assert!(
            s.find("-C AEMU_REDIR -m owner").unwrap() < s.find("-A AEMU_REDIR -m owner").unwrap()
        );
        assert!(
            s.find("-C AEMU_REDIR6 -m owner").unwrap() < s.find("-A AEMU_REDIR6 -m owner").unwrap()
        );
        // The scripts check their numbers themselves too.
        for script in [REDIR_ON_SH, REDIR_OFF_SH, REDIR_ALIVE_SH] {
            assert!(script.contains("*[!0-9]*"), "{script}");
        }
        // No script names a chain we didn't create.
        for script in [REDIR_ON_SH, REDIR_OFF_SH, REDIR_SWEEP_SH, REDIR_PROBE_SH] {
            for chain in ["AEMU_HOST", "AEMU_QUIC", " -F OUTPUT", " -X OUTPUT"] {
                assert!(!script.contains(chain), "{chain}");
            }
        }
    }

    #[cfg(unix)]
    fn nat(state: &std::path::Path) -> Vec<String> {
        table_of(state, "iptables.nat")
    }

    #[cfg(unix)]
    fn redir6(state: &std::path::Path) -> Vec<String> {
        table_of(state, "ip6tables")
    }

    #[cfg(unix)]
    #[test]
    fn on_is_idempotent_and_off_removes_only_its_uid() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        let on = redirect_on_args(U, 50_000, 50_001).unwrap();
        assert!(run(&on, &bin, state));
        let once = (nat(state), redir6(state));
        assert!(run(&on, &bin, state), "again");
        assert_eq!((nat(state), redir6(state)), once, "nothing stacked");
        let o = "AEMU_REDIR -m owner --uid-owner 10123";
        assert_eq!(
            nat(state),
            [
                "chain AEMU_REDIR".to_owned(),
                "OUTPUT -j AEMU_REDIR".to_owned(),
                format!("{o} -d 10.0.2.0/24 -j RETURN"),
                format!("{o} -d 127.0.0.0/8 -j RETURN"),
                format!("{o} -p tcp --dport 443 -j DNAT --to-destination 10.0.2.2:50000"),
                format!("{o} -p tcp --dport 80 -j DNAT --to-destination 10.0.2.2:50001"),
                format!("{o} -p tcp -j RETURN"),
            ]
        );
        assert_eq!(
            redir6(state),
            [
                "chain AEMU_REDIR6",
                "OUTPUT -j AEMU_REDIR6",
                "AEMU_REDIR6 -m owner --uid-owner 10123 -p tcp --dport 443 -j REJECT --reject-with tcp-reset",
                "AEMU_REDIR6 -m owner --uid-owner 10123 -p tcp --dport 80 -j REJECT --reject-with tcp-reset",
            ]
        );
        // A second app's rules, then the first one off: the second stays,
        // and so do the chains and hooks.
        assert!(run(
            &redirect_on_args(10_200, 50_010, 50_011).unwrap(),
            &bin,
            state
        ));
        assert!(run(&redirect_off_args(U).unwrap(), &bin, state));
        let left = nat(state);
        assert!(
            !left.iter().any(|r| r.contains("--uid-owner 10123 ")),
            "{left:?}"
        );
        assert_eq!(
            left.iter()
                .filter(|r| r.contains("--uid-owner 10200 "))
                .count(),
            5
        );
        assert!(left.contains(&"OUTPUT -j AEMU_REDIR".to_owned()));
        assert_eq!(redir6(state).len(), 4);
        // The last one off: chains and hooks go too.
        assert!(run(&redirect_off_args(10_200).unwrap(), &bin, state));
        assert!(
            run(&redirect_off_args(10_200).unwrap(), &bin, state),
            "twice"
        );
        assert_eq!(nat(state), Vec::<String>::new());
        assert_eq!(redir6(state), Vec::<String>::new());
        // Removal was checked with -C afterwards.
        let log = std::fs::read_to_string(state.join("log")).unwrap();
        assert!(
            log.contains(
                "iptables -t nat -C AEMU_REDIR -m owner --uid-owner 10123 -p tcp -j RETURN"
            )
        );
        assert!(log.contains("iptables -t nat -C OUTPUT -j AEMU_REDIR"));
    }

    #[cfg(unix)]
    #[test]
    fn on_replaces_stale_rules_of_the_uid() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &redirect_on_args(U, 50_000, 50_001).unwrap(),
            &bin,
            state
        ));
        assert!(run(
            &redirect_on_args(10_200, 50_020, 50_021).unwrap(),
            &bin,
            state
        ));
        assert!(run(
            &redirect_on_args(U, 50_010, 50_011).unwrap(),
            &bin,
            state
        ));
        let rules = nat(state);
        let mine = rules
            .iter()
            .filter(|r| r.contains("--uid-owner 10123 "))
            .count();
        assert_eq!(mine, 5, "{rules:?}");
        assert!(
            !rules
                .iter()
                .any(|r| r.contains(":50000") || r.contains(":50001")),
            "{rules:?}"
        );
        assert!(rules.iter().any(|r| r.ends_with("10.0.2.2:50010")));
        // The other uid's rules are untouched.
        assert_eq!(
            rules
                .iter()
                .filter(|r| r.contains("--uid-owner 10200 "))
                .count(),
            5
        );
    }

    /// Runs `args` with an `iptables` and `ip6tables` first on `PATH`
    /// whose `-S` fails.
    #[cfg(unix)]
    fn run_listing_fails(args: &[String], bin: &std::path::Path, state: &std::path::Path) -> bool {
        let first = state.join("first");
        std::fs::create_dir_all(&first).unwrap();
        for name in ["iptables", "ip6tables"] {
            aemu_testkit::scripts::write_script(
                &first,
                name,
                &format!(
                    r#"case " $* " in *" -S "*) exit 1 ;; esac
exec '{}/{name}' "$@""#,
                    bin.display()
                ),
            );
        }
        std::process::Command::new(&args[0])
            .args(&args[1..])
            .env(
                "PATH",
                format!("{}:{}:/usr/bin:/bin", first.display(), bin.display()),
            )
            .env("STATE", state)
            .status()
            .unwrap()
            .success()
    }

    #[cfg(unix)]
    #[test]
    fn off_keeps_the_hooks_when_the_listing_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &redirect_on_args(10_200, 50_020, 50_021).unwrap(),
            &bin,
            state
        ));
        // Off for a uid without rules while the listing fails: another
        // app's rules stay hooked in.
        run_listing_fails(&redirect_off_args(U).unwrap(), &bin, state);
        assert!(nat(state).contains(&"OUTPUT -j AEMU_REDIR".to_owned()));
        assert!(redir6(state).contains(&"OUTPUT -j AEMU_REDIR6".to_owned()));
        assert_eq!(nat(state).len(), 7);
    }

    #[cfg(unix)]
    #[test]
    fn off_fails_when_a_rule_stays() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &redirect_on_args(U, 50_000, 50_001).unwrap(),
            &bin,
            state
        ));
        // An iptables whose delete of the counting rule fails: the rule
        // stays, and the removal says so.
        let first = tmp.path().join("first");
        std::fs::create_dir_all(&first).unwrap();
        aemu_testkit::scripts::write_script(
            &first,
            "iptables",
            &format!(
                r#"case "$*" in *"-D AEMU_REDIR -m owner --uid-owner 10123 -p tcp -j RETURN"*) exit 1 ;; esac
exec '{}/iptables' "$@""#,
                bin.display()
            ),
        );
        let a = redirect_off_args(U).unwrap();
        let out = std::process::Command::new(&a[0])
            .args(&a[1..])
            .env(
                "PATH",
                format!("{}:{}:/usr/bin:/bin", first.display(), bin.display()),
            )
            .env("STATE", state)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.starts_with("iptables: "), "{stderr}");
    }

    #[cfg(unix)]
    #[test]
    fn on_fails_when_a_stale_rule_stays() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &redirect_on_args(U, 50_000, 50_001).unwrap(),
            &bin,
            state
        ));
        // The old pair's TLS rule can't be deleted: the new rules would
        // sit behind it, so the switch-on fails.
        let first = tmp.path().join("first");
        std::fs::create_dir_all(&first).unwrap();
        aemu_testkit::scripts::write_script(
            &first,
            "iptables",
            &format!(
                r#"case "$*" in *"-D AEMU_REDIR"*"10.0.2.2:50000"*) exit 1 ;; esac
exec '{}/iptables' "$@""#,
                bin.display()
            ),
        );
        let a = redirect_on_args(U, 50_010, 50_011).unwrap();
        let out = std::process::Command::new(&a[0])
            .args(&a[1..])
            .env(
                "PATH",
                format!("{}:{}:/usr/bin:/bin", first.display(), bin.display()),
            )
            .env("STATE", state)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.starts_with("iptables: "), "{stderr}");
    }

    #[cfg(unix)]
    #[test]
    fn sweep_removes_both_chains_and_every_hook() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        assert!(run(
            &redirect_on_args(U, 50_000, 50_001).unwrap(),
            &bin,
            state
        ));
        assert!(run(
            &redirect_on_args(10_200, 50_010, 50_011).unwrap(),
            &bin,
            state
        ));
        // A stacked hook (an older run) goes too.
        let f = state.join("iptables.nat");
        let mut text = std::fs::read_to_string(&f).unwrap();
        text.push_str("OUTPUT -j AEMU_REDIR\n");
        std::fs::write(&f, text).unwrap();
        // The QUIC block (not ours to sweep) stays.
        assert!(run(&crate::quic_block_args(true), &bin, state));
        assert!(run(&redirect_sweep_args(), &bin, state));
        assert!(run(&redirect_sweep_args(), &bin, state), "twice");
        assert_eq!(nat(state), Vec::<String>::new());
        let six = redir6(state);
        assert!(!six.iter().any(|r| r.contains("AEMU_REDIR6")), "{six:?}");
        assert!(six.iter().any(|r| r.contains("AEMU_QUIC")), "{six:?}");
        assert!(
            table_of(state, "iptables")
                .iter()
                .any(|r| r.contains("AEMU_QUIC"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_reports_ok_and_leaves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake_bin(tmp.path());
        let state = tmp.path();
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let a = redirect_probe_args();
        let out = std::process::Command::new(&a[0])
            .args(&a[1..])
            .env("PATH", path)
            .env("STATE", state)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(parse_probe(&String::from_utf8_lossy(&out.stdout)), Ok(()));
        assert_eq!(nat(state), Vec::<String>::new());
        assert_eq!(redir6(state), Vec::<String>::new());
    }

    #[test]
    fn probe_answers_are_read() {
        assert_eq!(parse_probe("aemu-redir-probe: ok\n"), Ok(()));
        assert_eq!(
            parse_probe("aemu-redir-probe: nat\n"),
            Err(RedirMissing::NatTable)
        );
        assert_eq!(
            parse_probe("aemu-redir-probe: dnat\n"),
            Err(RedirMissing::Dnat)
        );
        assert_eq!(
            parse_probe("noise\r\naemu-redir-probe: owner\r\n"),
            Err(RedirMissing::OwnerMatch)
        );
        for odd in [
            "",
            "ok",
            "aemu-redir-probe: maybe",
            "aemu-redir-probe: ok\naemu-redir-probe: ok\n",
            "aemu-redir-probe:ok",
        ] {
            assert_eq!(parse_probe(odd), Err(RedirMissing::Unreadable), "{odd:?}");
        }
        assert_eq!(
            RedirMissing::OwnerMatch.text(),
            "This device's kernel has no `owner` match"
        );
    }

    const LISTING: &str = "Chain AEMU_REDIR (1 references)
    pkts      bytes target     prot opt in     out     source               destination
       3      180 RETURN     all  --  *      *       0.0.0.0/0            10.0.2.0/24          owner UID match 10123
       0        0 RETURN     all  --  *      *       0.0.0.0/0            127.0.0.0/8          owner UID match 10123
      12      720 DNAT       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            owner UID match 10123 tcp dpt:443 to:10.0.2.2:50000
       1       60 DNAT       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            owner UID match 10123 tcp dpt:80 to:10.0.2.2:50001
       7      420 RETURN     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            owner UID match 10123
      99     5940 RETURN     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            owner UID match 10200
";

    #[test]
    fn other_ports_count_is_the_counting_rule_of_the_uid() {
        assert_eq!(parse_other_ports(LISTING, U), Some(7));
        assert_eq!(parse_other_ports(LISTING, 10_200), Some(99));
        assert_eq!(parse_other_ports(LISTING, 10_300), None);
        assert_eq!(parse_other_ports("", U), None);
        // Two counting rules of one uid: not trusted.
        let twice = format!(
            "{LISTING}       5 300 RETURN tcp -- * * 0.0.0.0/0 0.0.0.0/0 owner UID match 10123\n"
        );
        assert_eq!(parse_other_ports(&twice, U), None);
        // A huge count is read exactly; past u64 it isn't a number.
        let big =
            "18446744073709551615 0 RETURN tcp -- * * 0.0.0.0/0 0.0.0.0/0 owner UID match 10123";
        assert_eq!(parse_other_ports(big, U), Some(u64::MAX));
        let over =
            "18446744073709551616 0 RETURN tcp -- * * 0.0.0.0/0 0.0.0.0/0 owner UID match 10123";
        assert_eq!(parse_other_ports(over, U), None);
        // More matches after the uid: not the counting rule.
        let more = "5 0 RETURN tcp -- * * 0.0.0.0/0 0.0.0.0/0 owner UID match 10123 tcp dpt:22";
        assert_eq!(parse_other_ports(more, U), None);
    }

    #[test]
    fn alive_answers_are_read() {
        assert_eq!(parse_alive("aemu-redir-alive: 0\n"), Some(0));
        assert_eq!(parse_alive("aemu-redir-alive:       2\n"), Some(2));
        for odd in [
            "",
            "aemu-redir-alive: \n",
            "aemu-redir-alive: -1\n",
            "aemu-redir-alive: 1\naemu-redir-alive: 1\n",
            "aemu-redir-alive: 9999999999\n",
        ] {
            assert_eq!(parse_alive(odd), None, "{odd:?}");
        }
    }

    /// A small xorshift: the same cases every run.
    fn mutations(base: &str, rounds: usize, mut check: impl FnMut(&str)) {
        let mut seed: u64 = 0x5eed_2127;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = base.as_bytes().to_vec();
        for _ in 0..rounds {
            let mut bytes = base.clone();
            for _ in 0..(next() % 8) {
                let at = (next() as usize) % (bytes.len() + 1);
                match next() % 3 {
                    0 => bytes.insert(at, next() as u8),
                    1 if at < bytes.len() => {
                        bytes.remove(at);
                    }
                    _ if at < bytes.len() => bytes[at] = next() as u8,
                    _ => {}
                }
            }
            check(&String::from_utf8_lossy(&bytes));
        }
        // Every truncation.
        for n in 0..=base.len() {
            check(&String::from_utf8_lossy(&base[..n]));
        }
    }

    #[test]
    fn counter_parse_mutations_never_panic() {
        mutations(LISTING, 3_000, |text| {
            let _ = parse_other_ports(text, U);
            let _ = parse_other_ports(text, 10_200);
        });
        // A huge listing is read only up to the line cap.
        let many = "7 0 RETURN tcp -- * * 0.0.0.0/0 0.0.0.0/0 owner UID match 10999\n"
            .repeat(MAX_REDIR_LINES + 5);
        assert_eq!(parse_other_ports(&many, 10_999), None);
        let late = format!("{}{LISTING}", "x\n".repeat(MAX_REDIR_LINES));
        assert_eq!(parse_other_ports(&late, U), None, "past the line cap");
        assert_eq!(parse_other_ports(&"9".repeat(MAX_LINE + 1), U), None);
    }

    #[test]
    fn probe_parse_mutations_never_panic() {
        mutations("noise\naemu-redir-probe: owner\n", 3_000, |text| {
            let _ = parse_probe(text);
        });
        mutations("aemu-redir-alive: 12\n", 3_000, |text| {
            if let Some(n) = parse_alive(text) {
                assert!(n < 1_000_000_000);
            }
        });
    }
}
