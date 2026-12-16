use super::*;
use aemu_testkit::fixtures::{
    CERT_STATUS_API33_INJECTED, CERT_STATUS_API36_FRESH, CERT_STATUS_API36_INJECTED,
    INJECT_OUT_API36_OK, INJECT_OUT_NSENTER_FAILED,
};

/// The file name of the test CA (`tests/data/fixture-ca.crt`).
const OURS: &str = "92fe6ff2.0";
const FIXTURE: &str = include_str!("../../tests/data/fixture-ca.crt");

fn state(text: &str) -> DeviceCertState {
    parse_status(text.as_bytes()).unwrap()
}

fn known(list: &[(&str, IdentityStatus)]) -> Vec<(String, IdentityStatus)> {
    list.iter().map(|(n, s)| ((*n).to_owned(), *s)).collect()
}

#[test]
fn mount_mode_by_api_level() {
    use MountMode::*;
    assert_eq!(MountMode::for_api_level("30"), (ClassicTmpfs, None));
    assert_eq!(MountMode::for_api_level("33"), (ClassicTmpfs, None));
    assert_eq!(MountMode::for_api_level("34"), (ApexBind, None));
    assert_eq!(MountMode::for_api_level("35"), (ApexRbind, None));
    assert_eq!(MountMode::for_api_level("36.1"), (ApexRbind, None));
    assert_eq!(MountMode::for_api_level(" 34 "), (ApexBind, None));
    for odd in ["Baklava", "", "-1", "36x", "99999999999999999999"] {
        let (mode, note) = MountMode::for_api_level(odd);
        assert_eq!(mode, ApexRbind, "{odd}");
        assert!(note.is_some_and(|n| !n.is_empty()), "{odd}");
    }
}

#[test]
fn inject_args_pass_names_as_arguments_only() {
    let names = vec![OURS.to_owned(), "0badc0de.1".to_owned()];
    let plan = InstallPlan {
        mount: MountMode::ApexRbind,
        wanted: names.clone(),
    };
    let args = inject_args(&plan, "5eed5eed5eed5eed");
    assert_eq!(args[..4], ["sh", "-c", INJECT_SH, "sh"]);
    assert_eq!(args[4..6], ["rbind", "5eed5eed5eed5eed"]);
    assert_eq!(args[6..], names[..]);
    for mode in [MountMode::ClassicTmpfs, MountMode::ApexBind] {
        let plan = InstallPlan {
            mount: mode,
            wanted: vec![],
        };
        assert_eq!(inject_args(&plan, "m")[4], mode.arg());
    }
    let status = status_args(&names, "5eed5eed5eed5eed");
    assert_eq!(
        status[..5],
        ["sh", "-c", STATUS_SH, "sh", "5eed5eed5eed5eed"]
    );
    assert_eq!(status[5..], names[..]);
    for value in names.iter().map(String::as_str).chain(["5eed"]) {
        assert!(!INJECT_SH.contains(value), "{value}");
        assert!(!STATUS_SH.contains(value), "{value}");
    }
    // Both fit an adb shell-v2 command line with room to spare.
    assert!(INJECT_SH.len() < 12 * 1024, "{}", INJECT_SH.len());
    assert!(STATUS_SH.len() < 6 * 1024, "{}", STATUS_SH.len());
}

#[test]
fn parse_reports_each_step() {
    let report = parse_inject_output(INJECT_OUT_API36_OK.as_bytes()).unwrap();
    assert_eq!(report.failed, None);
    assert_eq!(report.steps.len(), 20);
    assert!(report.steps.iter().all(|(_, ok)| *ok));
    assert_eq!(report.steps[0], ("check arguments".to_owned(), true));
    assert_eq!(report.steps[19], ("bind apps".to_owned(), true));
    // A run that only had to remove nothing prints just `done`.
    let empty = parse_inject_output(b"done\n").unwrap();
    assert!(empty.steps.is_empty() && empty.failed.is_none());
}

#[test]
fn hostile_inject_output_is_refused() {
    for bad in [
        &b""[..],
        b"ok check root\n",
        b"ok check root\nhello\ndone\n",
        b"fail bind zygote\nok bind apps\n",
        b"done\nok check root\n",
        b"done\ndone\n",
        b"ok \n done\n",
        b"ok Check\xff\ndone\n",
        b"ok check\x1b[31m root\ndone\n",
    ] {
        assert!(
            matches!(parse_inject_output(bad), Err(CertError::Parse(_))),
            "{bad:?}"
        );
    }
    let long = format!("ok {}\ndone\n", "a".repeat(41));
    assert!(parse_inject_output(long.as_bytes()).is_err());
    let many = "ok a\n".repeat(200) + "done\n";
    assert!(parse_inject_output(many.as_bytes()).is_err());
}

#[test]
fn script_reports_the_failed_step() {
    let report = parse_inject_output(INJECT_OUT_NSENTER_FAILED.as_bytes()).unwrap();
    assert_eq!(report.failed.as_deref(), Some("bind zygote64"));
    assert_eq!(
        report.steps.last(),
        Some(&("bind zygote64".to_owned(), false))
    );
    assert!(report.steps[..report.steps.len() - 1].iter().all(|s| s.1));
}

#[test]
fn status_parses_the_fixtures() {
    let fresh = state(CERT_STATUS_API36_FRESH);
    assert!(!fresh.tmpfs);
    assert!(fresh.ours.is_empty() && fresh.same_content.is_empty());
    assert_eq!(fresh.system_names, ["00673b5b.0", "04f60c28.0"]);
    let injected = state(CERT_STATUS_API36_INJECTED);
    assert!(injected.tmpfs);
    assert_eq!(injected.ours, [OURS]);
    assert_eq!(injected.same_content, [OURS]);
    assert_eq!(injected.zygote_names, [OURS]);
    assert!(injected.user_names.is_empty());
    // Repeated lines are kept once.
    let twice = state("tmpfs yes\nsame 92fe6ff2.0\nsame 92fe6ff2.0\nend\n");
    assert_eq!(twice.same_content, [OURS]);
}

#[test]
fn hostile_status_output_is_refused() {
    for bad in [
        "",
        "tmpfs yes\n",
        "system 00673b5b.0\nend\n",
        "tmpfs maybe\nend\n",
        "tmpfs yes\nsystem ../../x\nend\n",
        "tmpfs yes\nsystem 00673B5B.0\nend\n",
        "tmpfs yes\nsystem 00673b5b.10\nend\n",
        "tmpfs yes\nother 00673b5b.0\nend\n",
        "tmpfs yes\nend\nsystem 00673b5b.0\n",
        "tmpfs yes\ntmpfs no\nend\n",
        "tmpfs yes\nsystem 00673b5b.0 x\nend\n",
    ] {
        assert!(
            matches!(parse_status(bad.as_bytes()), Err(CertError::Parse(_))),
            "{bad:?}"
        );
    }
    let root = parse_status(b"error root\n").unwrap_err();
    assert!(root.to_string().contains("root"), "{root}");
    let huge = format!("tmpfs no\n{}end\n", "system 00673b5b.0\n".repeat(30_000));
    assert!(parse_status(huge.as_bytes()).is_err());
}

#[test]
fn evaluate_fresh_is_not_trusted() {
    let st = state(CERT_STATUS_API36_FRESH);
    assert_eq!(
        evaluate(&st, OURS, &known(&[(OURS, IdentityStatus::Active)])),
        (CertStatus::NotTrusted, CertCurrency::Current)
    );
}

#[test]
fn evaluate_injected_is_system_current() {
    for text in [CERT_STATUS_API36_INJECTED, CERT_STATUS_API33_INJECTED] {
        assert_eq!(
            evaluate(
                &state(text),
                OURS,
                &known(&[(OURS, IdentityStatus::Active)])
            ),
            (
                CertStatus::Trusted(TrustStore::System),
                CertCurrency::Current
            )
        );
    }
}

#[test]
fn evaluate_rotated_cert_present_is_rotated() {
    let st = state(CERT_STATUS_API36_INJECTED);
    let new = "1234abcd.0";
    let list = known(&[
        (new, IdentityStatus::Active),
        (OURS, IdentityStatus::Rotated),
    ]);
    assert_eq!(
        evaluate(&st, new, &list),
        (
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Rotated
        )
    );
    let revoked = known(&[
        (new, IdentityStatus::Active),
        (OURS, IdentityStatus::Revoked),
    ]);
    assert_eq!(
        evaluate(&st, new, &revoked),
        (
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Revoked
        )
    );
    // Ours by name, but unknown to this data folder.
    assert_eq!(
        evaluate(&st, new, &known(&[(new, IdentityStatus::Active)])),
        (
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Foreign
        )
    );
    // The name alone counts for nothing: the content must match the pushed
    // copy.
    let mut other_content = st.clone();
    other_content.same_content.clear();
    assert_eq!(
        evaluate(
            &other_content,
            OURS,
            &known(&[(OURS, IdentityStatus::Active)])
        ),
        (CertStatus::NotTrusted, CertCurrency::Current)
    );
    // Not in zygote's view: new apps would not trust it.
    let mut not_in_zygote = st.clone();
    not_in_zygote.zygote_names.clear();
    assert_eq!(
        evaluate(
            &not_in_zygote,
            OURS,
            &known(&[(OURS, IdentityStatus::Active)])
        ),
        (CertStatus::NotTrusted, CertCurrency::Current)
    );
}

#[test]
fn evaluate_user_store_only_is_user() {
    let st = state("tmpfs no\nsystem 00673b5b.0\nuser 92fe6ff2.0\nend\n");
    assert_eq!(
        evaluate(&st, OURS, &known(&[(OURS, IdentityStatus::Active)])),
        (CertStatus::Trusted(TrustStore::User), CertCurrency::Current)
    );
}

#[test]
fn hash_collision_with_a_system_cert_gets_dot_1() {
    let st = state(CERT_STATUS_API36_FRESH);
    assert_eq!(cert_file_name("00673b5b", &st), "00673b5b.1");
    assert_eq!(cert_file_name("92fe6ff2", &st), OURS);
    let both = state("tmpfs no\nsystem 00673b5b.0\nsystem 00673b5b.1\nend\n");
    assert_eq!(cert_file_name("00673b5b", &both), "00673b5b.2");
}

#[test]
fn own_cert_is_not_a_collision_on_reapply() {
    let st = state(CERT_STATUS_API36_INJECTED);
    assert_eq!(cert_file_name("92fe6ff2", &st), OURS);
    // An earlier bump stays where it is.
    let bumped = state("tmpfs yes\nours 00673b5b.1\nsystem 00673b5b.0\nsystem 00673b5b.1\nend\n");
    assert_eq!(cert_file_name("00673b5b", &bumped), "00673b5b.1");
}

#[test]
fn device_cert_accepts_one_pem_ca_certificate() {
    let (hash, bytes) = device_cert(FIXTURE.as_bytes()).unwrap();
    assert_eq!(hash, "92fe6ff2");
    assert!(bytes.starts_with(b"-----BEGIN CERTIFICATE-----\n"));
    assert!(bytes.ends_with(b"-----END CERTIFICATE-----\n"));
    assert_eq!(
        device_cert(format!("\n{FIXTURE}\n\n").as_bytes())
            .unwrap()
            .1,
        bytes
    );
    let key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n"; // secret-scan:allow
    for bad in [
        String::new(),
        "not a certificate".to_owned(),
        format!("{FIXTURE}{FIXTURE}"),
        format!("{FIXTURE}trailing"),
        format!("junk\n{FIXTURE}"),
        key.to_owned(),
        FIXTURE.replace("MII", "MIJ"),
        format!("{FIXTURE}{}", " ".repeat(MAX_CERT_BYTES)),
    ] {
        assert!(device_cert(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

/// Runs the scripts under the host `sh` against a temporary root (the
/// `sh-test` hook) with stub `mount`, `umount`, `nsenter`, `chcon`, `chown`,
/// `id`, `pidof` and `ps` that log their calls and keep fake `mountinfo`
/// files. zygote64 is pid 100, its children 101 (running) and 102 (exited
/// meanwhile: no `/proc/102`).
#[cfg(unix)]
mod script {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const SYSTEM: [&str; 2] = ["00673b5b.0", "04f60c28.0"];
    const ROOT_MOUNT: &str = "20 1 253:0 / / ro - ext4 /dev/block/dm-0 ro\n";
    const SYS: &str = "/system/etc/security/cacerts";
    const APEX: &str = "/apex/com.android.conscrypt/cacerts";

    pub(super) struct Device {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        stubs: PathBuf,
        log: PathBuf,
        env: Vec<(String, String)>,
    }

    impl Device {
        /// `apex`: an API 34+ layout (the Conscrypt folder is a link to the
        /// system folder, so the fake "bind" shows the same files).
        pub(super) fn new(apex: bool) -> Device {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("root");
            let stubs = tmp.path().join("stubs");
            let log = tmp.path().join("calls.log");
            let sys = root.join(&SYS[1..]);
            std::fs::create_dir_all(&sys).unwrap();
            for n in SYSTEM {
                std::fs::write(sys.join(n), format!("system {n}\n")).unwrap();
            }
            if apex {
                let parent = root.join("apex/com.android.conscrypt");
                std::fs::create_dir_all(&parent).unwrap();
                std::os::unix::fs::symlink(&sys, parent.join("cacerts")).unwrap();
            }
            for p in ["self", "100", "101"] {
                let dir = root.join("proc").join(p);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("mountinfo"), ROOT_MOUNT).unwrap();
            }
            std::os::unix::fs::symlink(&root, root.join("proc/100/root")).unwrap();
            std::fs::create_dir_all(root.join("data/local/tmp/aemu-ca")).unwrap();
            std::fs::create_dir_all(&stubs).unwrap();
            write_stubs(&stubs);
            Device {
                _tmp: tmp,
                root,
                stubs,
                log,
                env: Vec::new(),
            }
        }

        pub(super) fn set(&mut self, key: &str, value: &str) {
            self.env.push((key.to_owned(), value.to_owned()));
        }

        pub(super) fn path(&self, device_path: &str) -> PathBuf {
            self.root.join(device_path.trim_start_matches('/'))
        }

        /// The device path `p` with the test root in front, as the script
        /// sees it.
        pub(super) fn rooted(&self, p: &str) -> String {
            format!("{}{p}", self.root.display())
        }

        pub(super) fn push(&self, name: &str, body: &str) {
            std::fs::write(self.path("/data/local/tmp/aemu-ca").join(name), body).unwrap();
        }

        pub(super) fn add_mount(&self, pid: &str, line: &str) {
            let p = self.path(&format!("/proc/{pid}/mountinfo"));
            let mut text = std::fs::read_to_string(&p).unwrap();
            text.push_str(line);
            std::fs::write(p, text).unwrap();
        }

        pub(super) fn run(&self, zero: &str, script: &str, args: &[&str]) -> (String, i32) {
            let path = format!(
                "{}:{}",
                self.stubs.display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let out = Command::new("sh")
                .arg("-c")
                .arg(script)
                .arg(zero)
                .args(args)
                .env("AEMU_ROOT", &self.root)
                .env("STUB_LOG", &self.log)
                .env("PATH", path)
                .envs(self.env.iter().map(|(k, v)| (k, v)))
                .output()
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            let body = text
                .strip_suffix("MARK")
                .unwrap_or_else(|| panic!("no marker in {text:?}"))
                .to_owned();
            (body, out.status.code().unwrap_or(-1))
        }

        pub(super) fn inject(&self, mode: &str, names: &[&str]) -> (String, i32) {
            let mut args = vec![mode, "MARK"];
            args.extend_from_slice(names);
            self.run("sh-test", INJECT_SH, &args)
        }

        pub(super) fn status(&self, names: &[&str]) -> String {
            let mut args = vec!["MARK"];
            args.extend_from_slice(names);
            let (out, code) = self.run("sh-test", STATUS_SH, &args);
            assert_eq!(code, 0, "{out}");
            out
        }

        /// The stub calls so far, and clears the log.
        pub(super) fn calls(&self) -> String {
            let text = std::fs::read_to_string(&self.log).unwrap_or_default();
            let _ = std::fs::remove_file(&self.log);
            text
        }

        pub(super) fn store(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.path(SYS))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        pub(super) fn ours(&self) -> String {
            std::fs::read_to_string(self.path("/data/local/tmp/aemu-ca/ours")).unwrap()
        }
    }

    fn write_stubs(dir: &Path) {
        use aemu_testkit::scripts::write_script;
        let mi = r#"mi="$AEMU_ROOT/proc/${AEMU_NS:-self}/mountinfo""#;
        write_script(
            dir,
            "mount",
            &format!(
                r#"echo "mount $* ns=${{AEMU_NS:-self}}" >> "$STUB_LOG"
{mi}
case "$1" in
  -t) echo "90 1 0:99 / $4 rw - tmpfs tmpfs rw" >> "$mi";;
  --bind|--rbind) echo "91 1 0:99 / $3 rw - tmpfs tmpfs rw" >> "$mi";;
esac"#
            ),
        );
        write_script(
            dir,
            "umount",
            &format!(
                r#"echo "umount $* ns=${{AEMU_NS:-self}}" >> "$STUB_LOG"
{mi}
for t; do :; done
grep -v " $t " "$mi" > "$mi.tmp"; mv "$mi.tmp" "$mi""#
            ),
        );
        write_script(
            dir,
            "nsenter",
            r#"echo "nsenter $*" >> "$STUB_LOG"
p=${1#--mount=}; p=${p%/ns/mnt}; p=${p##*/}; shift
[ "$1" = -- ] && shift
case " ${NSENTER_FAIL:-} " in *" $p "*) exit 1;; esac
AEMU_NS=$p exec "$@""#,
        );
        write_script(
            dir,
            "chcon",
            r#"echo "chcon $*" >> "$STUB_LOG"; [ -z "${CHCON_FAIL:-}" ]"#,
        );
        write_script(dir, "chown", r#"echo "chown $*" >> "$STUB_LOG""#);
        write_script(dir, "id", "echo 0");
        write_script(
            dir,
            "pidof",
            r#"case "$1" in zygote64) echo 100;; *) exit 1;; esac"#,
        );
        write_script(
            dir,
            "ps",
            r#"[ "$4" = 100 ] && printf '  PID\n  101\n  102\n'"#,
        );
    }

    fn mounts(calls: &str) -> Vec<&str> {
        calls
            .lines()
            .filter(|l| l.starts_with("mount ") || l.starts_with("umount "))
            .collect()
    }

    #[test]
    fn inject_fixtures_match_the_script() {
        let dev = Device::new(true);
        dev.push(OURS, FIXTURE);
        assert_eq!(
            dev.inject("rbind", &[OURS]),
            (INJECT_OUT_API36_OK.to_owned(), 0)
        );
        let mut failing = Device::new(true);
        failing.set("NSENTER_FAIL", "100");
        failing.push(OURS, FIXTURE);
        assert_eq!(
            failing.inject("rbind", &[OURS]),
            (INJECT_OUT_NSENTER_FAILED.to_owned(), 82)
        );
    }

    #[test]
    fn status_fixtures_match_the_script() {
        let dev = Device::new(true);
        assert_eq!(dev.status(&[OURS]), CERT_STATUS_API36_FRESH);
        dev.push(OURS, FIXTURE);
        assert_eq!(dev.inject("rbind", &[OURS]).1, 0);
        assert_eq!(dev.status(&[OURS]), CERT_STATUS_API36_INJECTED);
        let classic = Device::new(false);
        classic.push(OURS, FIXTURE);
        assert_eq!(classic.inject("classic", &[OURS]).1, 0);
        assert_eq!(classic.status(&[OURS]), CERT_STATUS_API33_INJECTED);
    }

    #[test]
    fn first_injection_mounts_once_and_binds_every_namespace() {
        let dev = Device::new(true);
        dev.push(OURS, FIXTURE);
        assert_eq!(dev.inject("rbind", &[OURS]).1, 0);
        let calls = dev.calls();
        let sys = dev.rooted(SYS);
        let apex = dev.rooted(APEX);
        assert_eq!(
            mounts(&calls),
            [
                format!("mount -t tmpfs tmpfs {sys} ns=self"),
                format!("mount --rbind {sys} {apex} ns=self"),
                format!("mount --rbind {sys} {apex} ns=100"),
                format!("mount --rbind {sys} {apex} ns=101"),
            ]
        );
        // The child 102 exited meanwhile (no /proc/102): skipped, not a
        // failure.
        assert!(!calls.contains("/proc/102/"), "{calls}");
        assert!(calls.contains(&format!("chcon u:object_r:system_file:s0 {sys}\n")));
        assert!(calls.contains(&format!("chown root:root {sys}\n")));
        assert_eq!(dev.store(), ["00673b5b.0", "04f60c28.0", OURS]);
        assert_eq!(
            std::fs::read_to_string(dev.path(SYS).join(OURS)).unwrap(),
            FIXTURE
        );
        assert_eq!(dev.ours(), format!("{OURS}\n"));
        assert!(!dev.path("/data/local/tmp/aemu-ca/base").exists());
    }

    #[test]
    fn reapply_rewrites_files_without_remounting() {
        let dev = Device::new(true);
        dev.push(OURS, FIXTURE);
        assert_eq!(dev.inject("rbind", &[OURS]).1, 0);
        dev.calls();
        dev.push(OURS, "-----BEGIN CERTIFICATE-----\nnew\n");
        let (out, code) = dev.inject("rbind", &[OURS]);
        assert_eq!(code, 0, "{out}");
        let calls = dev.calls();
        assert!(mounts(&calls).is_empty(), "{calls}");
        assert!(!calls.contains("nsenter"), "{calls}");
        assert!(!out.contains("mount tmpfs"), "{out}");
        assert_eq!(
            std::fs::read_to_string(dev.path(SYS).join(OURS)).unwrap(),
            "-----BEGIN CERTIFICATE-----\nnew\n"
        );
        // A third run is the same: still one tmpfs and one bind per namespace.
        assert_eq!(dev.inject("rbind", &[OURS]).1, 0);
        assert!(mounts(&dev.calls()).is_empty());
        for pid in ["self", "100", "101"] {
            let mi = std::fs::read_to_string(dev.path(&format!("/proc/{pid}/mountinfo"))).unwrap();
            assert!(mi.lines().count() <= 3, "{pid}: {mi}");
        }
    }

    #[test]
    fn revoked_name_is_removed_from_ours() {
        let dev = Device::new(true);
        let new = "1234abcd.0";
        dev.push(OURS, FIXTURE);
        dev.push(new, "-----BEGIN CERTIFICATE-----\nnew\n");
        assert_eq!(dev.inject("rbind", &[OURS, new]).1, 0);
        assert_eq!(dev.ours(), format!("{OURS}\n{new}\n"));
        dev.calls();
        assert_eq!(dev.inject("rbind", &[new]).1, 0);
        assert_eq!(dev.store(), ["00673b5b.0", "04f60c28.0", new]);
        assert_eq!(dev.ours(), format!("{new}\n"));
        assert!(mounts(&dev.calls()).is_empty());
        // An empty list removes the rest; the system certificates stay.
        assert_eq!(dev.inject("rbind", &[]).1, 0);
        assert_eq!(dev.store(), SYSTEM);
        assert_eq!(dev.ours(), "");
    }

    #[test]
    fn nothing_wanted_and_no_tmpfs_does_nothing() {
        let dev = Device::new(true);
        assert_eq!(dev.inject("rbind", &[]), ("ok check arguments\nok check root\nok check certificates\nok check nsenter\nok check conscrypt\ndone\n".to_owned(), 0));
        assert!(mounts(&dev.calls()).is_empty());
    }

    #[test]
    fn rbind_used_on_35_and_bind_on_34() {
        for (mode, flag) in [("bind", "--bind"), ("rbind", "--rbind")] {
            let dev = Device::new(true);
            dev.push(OURS, FIXTURE);
            assert_eq!(dev.inject(mode, &[OURS]).1, 0);
            let calls = dev.calls();
            let binds: Vec<&str> = mounts(&calls)
                .into_iter()
                .filter(|l| !l.starts_with("mount -t"))
                .collect();
            assert_eq!(binds.len(), 3, "{calls}");
            assert!(
                binds
                    .iter()
                    .all(|l| l.starts_with(&format!("mount {flag} ")))
            );
        }
        // Classic: one tmpfs, no bind, no nsenter.
        let dev = Device::new(false);
        dev.push(OURS, FIXTURE);
        let (out, code) = dev.inject("classic", &[OURS]);
        assert_eq!(code, 0, "{out}");
        let calls = dev.calls();
        assert_eq!(mounts(&calls).len(), 1, "{calls}");
        assert!(!calls.contains("nsenter"));
        assert!(!out.contains("bind"));
    }

    #[test]
    fn a_stale_mount_in_a_namespace_is_replaced_not_stacked() {
        let dev = Device::new(true);
        let apex = dev.rooted(APEX);
        dev.add_mount("101", &format!("70 20 0:50 / {apex} rw - tmpfs tmpfs rw\n"));
        dev.push(OURS, FIXTURE);
        assert_eq!(dev.inject("bind", &[OURS]).1, 0);
        let calls = dev.calls();
        assert!(
            calls.contains(&format!("umount -l {apex} ns=101")),
            "{calls}"
        );
        let mi = std::fs::read_to_string(dev.path("/proc/101/mountinfo")).unwrap();
        assert!(!mi.contains("0:50"), "{mi}");
        assert_eq!(mi.matches(&apex).count(), 1, "{mi}");
    }

    #[test]
    fn a_failure_on_a_fresh_tmpfs_unmounts_it() {
        let mut dev = Device::new(true);
        dev.set("CHCON_FAIL", "1");
        dev.push(OURS, FIXTURE);
        let (out, code) = dev.inject("rbind", &[OURS]);
        assert_eq!(code, 78, "{out}");
        assert!(out.ends_with("fail set labels\n"), "{out}");
        let calls = dev.calls();
        assert!(
            calls.contains(&format!("umount {} ns=self", dev.rooted(SYS))),
            "{calls}"
        );
        assert!(!calls.contains("--rbind"));
    }

    #[test]
    fn a_live_child_that_cannot_be_entered_fails() {
        let mut dev = Device::new(true);
        dev.set("NSENTER_FAIL", "101");
        dev.push(OURS, FIXTURE);
        let (out, code) = dev.inject("rbind", &[OURS]);
        assert_eq!(code, 84, "{out}");
        assert!(out.ends_with("ok find zygote\nfail bind apps\n"), "{out}");
    }

    #[test]
    fn a_system_cert_under_our_name_is_never_replaced() {
        let dev = Device::new(true);
        std::fs::write(dev.path(SYS).join(OURS), "system cert\n").unwrap();
        dev.push(OURS, FIXTURE);
        let (out, code) = dev.inject("rbind", &[OURS]);
        assert_eq!(code, 74, "{out}");
        assert!(out.ends_with("fail check free names\n"), "{out}");
        assert_eq!(
            std::fs::read_to_string(dev.path(SYS).join(OURS)).unwrap(),
            "system cert\n"
        );
    }

    #[test]
    fn bad_arguments_and_missing_files_fail_early() {
        let dev = Device::new(true);
        for (args, code, step) in [
            (&["rbind", "MARK", "../x"][..], 64, "check arguments"),
            (&["other", "MARK"][..], 64, "check arguments"),
            (
                &["rbind", "MARK", "1234abcd.0"][..],
                66,
                "check certificates",
            ),
        ] {
            let (out, got) = dev.run("sh-test", INJECT_SH, args);
            assert_eq!(got, code, "{out}");
            assert!(out.ends_with(&format!("fail {step}\n")), "{out}");
        }
        let classic = Device::new(false);
        classic.push(OURS, FIXTURE);
        let (out, code) = classic.inject("rbind", &[OURS]);
        assert_eq!(code, 68, "{out}");
        assert!(mounts(&classic.calls()).is_empty());
    }

    #[test]
    fn the_test_root_is_ignored_in_production() {
        // `$0` is `sh` in every production call: AEMU_ROOT has no effect,
        // so the script looks at the host's real (missing) device paths and
        // stops before changing anything.
        let dev = Device::new(true);
        dev.push(OURS, FIXTURE);
        let (out, code) = dev.run("sh", INJECT_SH, &["rbind", "MARK", OURS]);
        assert_eq!(code, 66, "{out}");
        assert!(mounts(&dev.calls()).is_empty());
        assert_eq!(dev.store(), SYSTEM);
    }
}
