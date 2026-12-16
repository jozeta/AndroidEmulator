//! A simulated Research device certificate store for the fake adb, and
//! identities made in a harness's data folder (shared by the certificate
//! and proxy tests).
#![allow(dead_code)]

use super::Harness;
use aemu_certs::CertStore;
use aemu_testkit::fixtures::INJECT_OUT_API36_OK;
use aemu_testkit::scripts::AdbRule;
use std::path::PathBuf;

/// A simulated device for the fake adb. `state` holds the `<name> <sha256>`
/// lines our last install left (no file: no tmpfs yet); `status` prints it
/// in `status.sh`'s format, `inject` replaces it with the pairs it was given
/// (unless `inject-out` holds a failure), `push` notes the pushed file.
/// `user` holds the user store's `<name> <sha256>` lines (`usha` in the
/// status); `user` (the `user.sh` call) removes the pairs it was given when
/// the line matches and adds its certificate (refused when another file
/// holds the name), logged as `user +<added> -<removed>...`; `chrome` is
/// Chrome's force-stop. Every call is logged to `calls`, one short line
/// each.
pub const DEV_SH: &str = r#"D="$(dirname "$0")"
op=$1; shift
marker=""; name=""; pairs=""; names=""; pushed=""; next=""
for a in "$@"; do
  [ "$next" = 1 ] && { pushed=$(basename "$a"); next=""; }
  [ "$a" = push ] && next=1
  v=${a#\'}; v=${v%\'}
  case "$v" in ""|*[!0-9a-f.]*) continue;; esac
  if [ ${#v} -eq 16 ] && [ -z "$marker" ]; then marker=$v; continue; fi
  if [ ${#v} -eq 10 ]; then name=$v; continue; fi
  if [ ${#v} -eq 64 ] && [ -n "$name" ]; then
    pairs="$pairs$name $v
"
    names="$names $name"; name=""
  fi
done
case "$op" in
  push) echo "push $pushed" >> "$D/calls" ;;
  prep)
    echo "prep" >> "$D/calls"
    case "$(cat "$D/prep-mode" 2>/dev/null)" in
      notdir) echo notdir ;;
      adberr) echo "error: device offline" >&2; exit 1 ;;
    esac
    printf %s "$marker" ;;
  root)
    # Not logged in `calls`. `root-fail`: so many `adb root` calls fail
    # as on a device that is still offline.
    f=$(cat "$D/root-fail" 2>/dev/null || echo 0)
    if [ "$f" -gt 0 ]; then
      echo $((f - 1)) > "$D/root-fail"; echo "error: device offline" >&2; exit 1
    fi
    echo "restarting adbd as root" ;;
  status)
    echo "status" >> "$D/calls"
    # adbd restarted mid-script: part of the output, no marker, exit 0
    # (exec-out has no exit status).
    n=$(cat "$D/status-cut" 2>/dev/null || echo 0)
    if [ "$n" -gt 0 ]; then
      echo $((n - 1)) > "$D/status-cut"; echo "tmpfs no"; exit 0
    fi
    # adb itself fails: `error: <text>` on stderr, exit 1.
    f=$(cat "$D/status-fail" 2>/dev/null || echo 0)
    if [ "$f" -gt 0 ]; then
      echo $((f - 1)) > "$D/status-fail"; cat "$D/status-fail-text" >&2; exit 1
    fi
    if [ -f "$D/state" ]; then echo "tmpfs yes"; else echo "tmpfs no"; fi
    echo "system 00673b5b.0"
    if [ -f "$D/state" ]; then
      while read -r n h; do
        [ -n "$n" ] || continue
        echo "ours $n"; echo "system $n"; echo "sha $n $h"; echo "zsha $n $h"
      done < "$D/state"
    fi
    if [ -f "$D/user" ]; then
      while read -r n h; do
        [ -n "$n" ] || continue
        echo "user $n"; echo "usha $n $h"
      done < "$D/user"
    fi
    echo end
    printf %s "$marker" ;;
  inject)
    echo "inject$names" >> "$D/calls"
    mode=$(cat "$D/inject-mode" 2>/dev/null)
    case "$mode" in
      nomarker) cat "$D/inject-out"; exit 0 ;;
      nodone) grep -v '^done$' "$D/inject-out"; printf %s "$marker"; exit 0 ;;
      adberr) echo "error: closed" >&2; exit 1 ;;
    esac
    cat "$D/inject-out"
    if [ ! -f "$D/inject-fails" ]; then printf %s "$pairs" > "$D/state"; fi
    printf %s "$marker" ;;
  user)
    rest=""; seen=""
    for a in "$@"; do
      v=${a#\'}; v=${v%\'}
      if [ -n "$seen" ]; then rest="$rest $v"
      elif [ -n "$marker" ] && [ "$v" = "$marker" ]; then seen=1; fi
    done
    # shellcheck disable=SC2086
    set -- $rest
    dst=$2; want=$3; shift 3
    log="user"; [ "$dst" = - ] || log="$log +$dst"
    touch "$D/user"; changed=0
    while [ $# -gt 1 ]; do
      log="$log -$1"
      if grep -qx "$1 $2" "$D/user"; then
        grep -vx "$1 $2" "$D/user" > "$D/user.tmp"; mv "$D/user.tmp" "$D/user"; changed=1
      fi
      shift 2
    done
    echo "$log" >> "$D/calls"
    echo "ok check user arguments"
    if [ -f "$D/user-fails" ]; then
      echo "fail remove user copies"; printf %s "$marker"; exit 0
    fi
    if [ "$dst" != - ] && ! grep -qx "$dst $want" "$D/user"; then
      if grep -q "^$dst " "$D/user"; then
        echo "fail check user name"; printf %s "$marker"; exit 0
      fi
      echo "$dst $want" >> "$D/user"; changed=1
    fi
    if [ "$changed" = 1 ]; then echo "ok changed"; fi
    echo done
    printf %s "$marker" ;;
  chrome) echo "force-stop chrome" >> "$D/calls" ;;
esac
"#;

pub struct FakeDevice {
    pub dir: PathBuf,
}

impl FakeDevice {
    pub fn new(h: &Harness) -> FakeDevice {
        let dir = h.tmp.path().join("device");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("dev.sh"), DEV_SH).unwrap();
        std::fs::write(dir.join("inject-out"), INJECT_OUT_API36_OK).unwrap();
        FakeDevice { dir }
    }

    pub fn run(&self, op: &str) -> String {
        format!(
            "sh '{}' {op} \"$@\" || exit $?",
            self.dir.join("dev.sh").display()
        )
    }

    /// The adb rules of this device (booted, root, scripts, push).
    pub fn rules(&self) -> Vec<AdbRule> {
        vec![
            AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", "1\n"),
            AdbRule::ok("*\"check arguments\"*", "").then(&self.run("inject")),
            AdbRule::ok("*\"check user arguments\"*", "").then(&self.run("user")),
            AdbRule::ok("*\"'am' 'force-stop' 'com.android.chrome'\"*", "")
                .then(&self.run("chrome")),
            AdbRule::ok("*\"error arguments\"*", "").then(&self.run("status")),
            AdbRule::ok("*\" push \"*", "").then(&self.run("push")),
            AdbRule::ok("*\"mkdir -p --\"*", "").then(&self.run("prep")),
        ]
    }

    /// The device already holds these certificates (as after an install:
    /// in the system store and the user store).
    pub fn holds(&self, certs: &[&Cert]) {
        self.holds_system(certs);
        let pairs: Vec<(&str, &str)> = certs
            .iter()
            .map(|c| (c.file_name.as_str(), c.sha256.as_str()))
            .collect();
        self.user_holds(&pairs);
    }

    /// The device holds these certificates in the system store only (as
    /// after an install by an earlier version).
    pub fn holds_system(&self, certs: &[&Cert]) {
        let text: String = certs
            .iter()
            .map(|c| format!("{} {}\n", c.file_name, c.sha256))
            .collect();
        std::fs::write(self.dir.join("state"), text).unwrap();
    }

    /// The user store holds these `(name, sha256)` files.
    pub fn user_holds(&self, files: &[(&str, &str)]) {
        let text: String = files.iter().map(|(n, h)| format!("{n} {h}\n")).collect();
        std::fs::write(self.dir.join("user"), text).unwrap();
    }

    /// The user store's `<name> <sha256>` lines.
    pub fn user_store(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("user"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Forget what the system store held (a cold boot: the tmpfs is gone,
    /// the user store in `/data` stays).
    pub fn reset(&self) {
        let _ = std::fs::remove_file(self.dir.join("state"));
    }

    pub fn fail_inject(&self, out: &str) {
        std::fs::write(self.dir.join("inject-out"), out).unwrap();
        std::fs::write(self.dir.join("inject-fails"), "").unwrap();
    }

    /// Every user-store run fails at its removal step.
    pub fn fail_user(&self) {
        std::fs::write(self.dir.join("user-fails"), "").unwrap();
    }

    /// The next install prints `mode`'s broken output (see `DEV_SH`).
    pub fn break_inject(&self, mode: &str) {
        std::fs::write(self.dir.join("inject-mode"), mode).unwrap();
    }

    /// The next `n` status checks are cut off before the marker, as when
    /// adbd restarts while the script runs.
    pub fn cut_status(&self, n: u32) {
        std::fs::write(self.dir.join("status-cut"), n.to_string()).unwrap();
    }

    /// An `adb root` rule (for [`Harness::with_adb_first`]) whose next `n`
    /// calls fail with "error: device offline".
    pub fn failing_root(&self, n: u32) -> AdbRule {
        std::fs::write(self.dir.join("root-fail"), n.to_string()).unwrap();
        AdbRule::ok("*\" root\"", "").then(&self.run("root"))
    }

    /// The next `n` status calls fail in adb itself with `stderr` (exit 1).
    pub fn fail_status(&self, n: u32, stderr: &str) {
        std::fs::write(self.dir.join("status-fail-text"), stderr).unwrap();
        std::fs::write(self.dir.join("status-fail"), n.to_string()).unwrap();
    }

    /// The push folder check fails: `notdir` (a planted link, say) or
    /// `adberr` (adb itself fails).
    pub fn fail_prep(&self, mode: &str) {
        std::fs::write(self.dir.join("prep-mode"), mode).unwrap();
    }

    pub fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// An identity's certificate as a device holds it.
#[derive(Debug, Clone)]
pub struct Cert {
    pub id: String,
    pub file_name: String,
    pub sha256: String,
}

pub fn cert_of(h: &Harness, id: &str) -> Cert {
    let store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
    let id_ = aemu_certs::IdentityId::parse(id).unwrap();
    let dc = aemu_certs::device_cert(store.cert_pem(&id_).unwrap().as_bytes()).unwrap();
    Cert {
        id: id.to_owned(),
        file_name: format!("{}.0", dc.subject_hash),
        sha256: dc.sha256,
    }
}

/// Creates an identity in the harness's data folder (before the core runs).
pub fn new_identity(h: &Harness, name: &str) -> Cert {
    let mut store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
    let id = store.create(name).unwrap();
    cert_of(h, id.as_str())
}

/// Makes `id` the default identity in the settings file.
pub fn set_default(h: &Harness, id: &str) {
    let mut text = std::fs::read_to_string(&h.paths.settings_file).unwrap();
    text.push_str(&format!("default_identity = \"{id}\"\n"));
    std::fs::write(&h.paths.settings_file, text).unwrap();
}

fn avd_of(h: &Harness, device: &str) -> aemu_avd::Avd {
    aemu_avd::list_avds(&h.paths.avd_home)
        .into_iter()
        .find(|a| a.id == device)
        .unwrap()
}

/// Records in the device's `aemu.toml` that the user installed the
/// certificate on it (as an earlier Install did).
pub fn record_install(h: &Harness, device: &str) {
    aemu_avd::update_meta(&mut avd_of(h, device), |m| m.ca_installed = true).unwrap();
}

/// Whether the device's `aemu.toml` records an install by the user.
pub fn install_recorded(h: &Harness, device: &str) -> bool {
    avd_of(h, device).meta.ca_installed
}
