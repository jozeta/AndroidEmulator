use super::*;
use aemu_testkit::fixtures::{
    CERT_STATUS_API33_INJECTED, CERT_STATUS_API36_FRESH, CERT_STATUS_API36_INJECTED,
    FIXTURE_CA_SHA256, INJECT_OUT_API36_OK, INJECT_OUT_NSENTER_FAILED,
};

/// The file name of the test CA (`tests/data/fixture-ca.crt`).
const OURS: &str = "92fe6ff2.0";
const FIXTURE: &str = include_str!("../../tests/data/fixture-ca.crt");
const OTHER_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn state(text: &str) -> DeviceCertState {
    parse_status(text.as_bytes()).unwrap()
}

fn cref(name: &str, sha: &str) -> CertRef {
    CertRef {
        file_name: name.to_owned(),
        sha256: sha.to_owned(),
    }
}

fn ours_ref() -> CertRef {
    cref(OURS, FIXTURE_CA_SHA256)
}

fn known(list: &[(CertRef, IdentityStatus)]) -> Vec<(CertRef, IdentityStatus)> {
    list.to_vec()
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
    let wanted = vec![ours_ref(), cref("0badc0de.1", OTHER_SHA)];
    let plan = InstallPlan {
        mount: MountMode::ApexRbind,
        wanted: wanted.clone(),
    };
    let args = inject_args(&plan, "5eed5eed5eed5eed");
    assert_eq!(args[..4], ["sh", "-c", INJECT_SH, "sh"]);
    assert_eq!(args[4..6], ["rbind", "5eed5eed5eed5eed"]);
    assert_eq!(
        args[6..],
        [OURS, FIXTURE_CA_SHA256, "0badc0de.1", OTHER_SHA]
    );
    for mode in [MountMode::ClassicTmpfs, MountMode::ApexBind] {
        let plan = InstallPlan {
            mount: mode,
            wanted: vec![],
        };
        assert_eq!(inject_args(&plan, "m")[4], mode.arg());
    }
    let names = vec![OURS.to_owned(), "0badc0de.1".to_owned()];
    let status = status_args(&names, "5eed5eed5eed5eed");
    assert_eq!(
        status[..5],
        ["sh", "-c", STATUS_SH, "sh", "5eed5eed5eed5eed"]
    );
    assert_eq!(status[5..], names[..]);
    for value in [OURS, "0badc0de", "5eed", FIXTURE_CA_SHA256, OTHER_SHA] {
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
    assert_eq!(report.steps.len(), 25);
    assert!(report.steps.iter().all(|(_, ok)| *ok));
    assert_eq!(report.steps[0], ("check arguments".to_owned(), true));
    assert_eq!(report.steps[24], ("bind apps".to_owned(), true));
    // A run that had nothing to do prints just `done`.
    let empty = parse_inject_output(b"done\n").unwrap();
    assert!(empty.steps.is_empty() && empty.failed.is_none());
}

#[test]
fn a_failed_roll_back_is_reported_after_the_failed_step() {
    let report = parse_inject_output(b"ok check root\nfail set labels\nfail roll back\n").unwrap();
    assert_eq!(report.failed.as_deref(), Some("set labels"));
    assert_eq!(report.steps.last(), Some(&("roll back".to_owned(), false)));
    assert!(report.rollback_failed);
    let plain = parse_inject_output(INJECT_OUT_NSENTER_FAILED.as_bytes()).unwrap();
    assert!(!plain.rollback_failed);
}

#[test]
fn hostile_inject_output_is_refused() {
    for bad in [
        &b""[..],
        b"ok check root\n",
        b"ok check root\nhello\ndone\n",
        b"fail bind zygote\nok bind apps\n",
        b"fail bind zygote\nfail roll back\nfail roll back\n",
        b"fail roll back\n",
        b"fail x\nfail y\n",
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
    assert!(fresh.ours.is_empty() && fresh.store_sha256.is_empty());
    assert_eq!(fresh.system_names, ["00673b5b.0", "04f60c28.0"]);
    let injected = state(CERT_STATUS_API36_INJECTED);
    assert!(injected.tmpfs);
    assert_eq!(injected.ours, [OURS]);
    let pair = vec![(OURS.to_owned(), FIXTURE_CA_SHA256.to_owned())];
    assert_eq!(injected.store_sha256, pair);
    assert_eq!(injected.zygote_sha256, pair);
    assert!(injected.user_names.is_empty());
    // Repeated lines are kept once.
    let line = format!("sha {OURS} {FIXTURE_CA_SHA256}\n");
    let twice = state(&format!("tmpfs yes\n{line}{line}end\n"));
    assert_eq!(twice.store_sha256, pair);
}

#[test]
fn hostile_status_output_is_refused() {
    let h = FIXTURE_CA_SHA256;
    for bad in [
        String::new(),
        "tmpfs yes\n".into(),
        "system 00673b5b.0\nend\n".into(),
        "tmpfs maybe\nend\n".into(),
        "tmpfs yes\nsystem ../../x\nend\n".into(),
        "tmpfs yes\nsystem 00673B5B.0\nend\n".into(),
        "tmpfs yes\nsystem 00673b5b.10\nend\n".into(),
        "tmpfs yes\nother 00673b5b.0\nend\n".into(),
        "tmpfs yes\nend\nsystem 00673b5b.0\n".into(),
        "tmpfs yes\ntmpfs no\nend\n".into(),
        "tmpfs yes\nsystem 00673b5b.0 x\nend\n".into(),
        format!("tmpfs yes\nsha {OURS}\nend\n"),
        format!("tmpfs yes\nsha {OURS} {}\nend\n", &h[..63]),
        format!("tmpfs yes\nsha {OURS} {}\nend\n", h.to_uppercase()),
        format!("tmpfs yes\nzsha {OURS} {h} x\nend\n"),
        format!("tmpfs yes\nsha {OURS} {h}\nsha {OURS} {OTHER_SHA}\nend\n"),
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
        evaluate(
            &st,
            &ours_ref(),
            &known(&[(ours_ref(), IdentityStatus::Active)])
        ),
        (CertStatus::NotTrusted, CertCurrency::Current)
    );
}

#[test]
fn evaluate_injected_is_system_current() {
    for text in [CERT_STATUS_API36_INJECTED, CERT_STATUS_API33_INJECTED] {
        assert_eq!(
            evaluate(
                &state(text),
                &ours_ref(),
                &known(&[(ours_ref(), IdentityStatus::Active)])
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
    let new = cref("1234abcd.0", OTHER_SHA);
    let list = known(&[
        (new.clone(), IdentityStatus::Active),
        (ours_ref(), IdentityStatus::Rotated),
    ]);
    assert_eq!(
        evaluate(&st, &new, &list),
        (
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Rotated
        )
    );
    let revoked = known(&[
        (new.clone(), IdentityStatus::Active),
        (ours_ref(), IdentityStatus::Revoked),
    ]);
    assert_eq!(
        evaluate(&st, &new, &revoked),
        (
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Revoked
        )
    );
    // Ours by the device's list, but unknown to this data folder.
    assert_eq!(
        evaluate(&st, &new, &known(&[(new.clone(), IdentityStatus::Active)])),
        (
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Foreign
        )
    );
    // The name alone counts for nothing: the hash must be the identity's.
    let wrong = cref(OURS, OTHER_SHA);
    assert_eq!(
        evaluate(
            &st,
            &wrong,
            &known(&[(wrong.clone(), IdentityStatus::Active)])
        ),
        (CertStatus::NotTrusted, CertCurrency::Current)
    );
    // Not (or not the same) in zygote's view: new apps would not trust it.
    let mut not_in_zygote = st.clone();
    not_in_zygote.zygote_sha256.clear();
    let mut other_in_zygote = st.clone();
    other_in_zygote.zygote_sha256 = vec![(OURS.to_owned(), OTHER_SHA.to_owned())];
    for s in [not_in_zygote, other_in_zygote] {
        assert_eq!(
            evaluate(
                &s,
                &ours_ref(),
                &known(&[(ours_ref(), IdentityStatus::Active)])
            ),
            (CertStatus::NotTrusted, CertCurrency::Current)
        );
    }
}

#[test]
fn evaluate_user_store_only_is_user() {
    let st = state(&format!(
        "tmpfs no\nsystem 00673b5b.0\nuser {OURS}\nusha {OURS} {FIXTURE_CA_SHA256}\nend\n"
    ));
    assert_eq!(
        evaluate(
            &st,
            &ours_ref(),
            &known(&[(ours_ref(), IdentityStatus::Active)])
        ),
        (CertStatus::Trusted(TrustStore::User), CertCurrency::Current)
    );
}

/// The system copy and the user copy (for Chrome) both ours.
fn both_stores() -> DeviceCertState {
    state(&format!(
        "{}user {OURS}\nusha {OURS} {FIXTURE_CA_SHA256}\nend\n",
        CERT_STATUS_API36_INJECTED.trim_end_matches("end\n")
    ))
}

#[test]
fn status_reads_the_user_store_hashes() {
    let st = both_stores();
    assert_eq!(st.user_names, [OURS]);
    assert_eq!(
        st.user_sha256,
        [(OURS.to_owned(), FIXTURE_CA_SHA256.to_owned())]
    );
    for bad in [
        format!("tmpfs no\nusha {OURS}\nend\n"),
        format!("tmpfs no\nusha ../x {FIXTURE_CA_SHA256}\nend\n"),
        format!("tmpfs no\nusha {OURS} {FIXTURE_CA_SHA256} x\nend\n"),
        format!("tmpfs no\nusha {OURS} {FIXTURE_CA_SHA256}\nusha {OURS} {OTHER_SHA}\nend\n"),
    ] {
        assert!(parse_status(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn evaluate_both_stores_is_system_and_user() {
    assert_eq!(
        evaluate(
            &both_stores(),
            &ours_ref(),
            &known(&[(ours_ref(), IdentityStatus::Active)])
        ),
        (
            CertStatus::Trusted(TrustStore::SystemAndUser),
            CertCurrency::Current
        )
    );
}

#[test]
fn a_user_copy_with_other_bytes_is_not_ours() {
    // Same name, other contents (another CA, or one the user installed).
    let st = state(&format!(
        "tmpfs no\nuser {OURS}\nusha {OURS} {OTHER_SHA}\nend\n"
    ));
    assert_eq!(
        evaluate(
            &st,
            &ours_ref(),
            &known(&[(ours_ref(), IdentityStatus::Active)])
        ),
        (CertStatus::NotTrusted, CertCurrency::Current)
    );
    assert!(user_copies(&st, &[ours_ref()]).is_empty());
    // Our name is taken: the next free one.
    assert_eq!(
        user_file_name("92fe6ff2", FIXTURE_CA_SHA256, &st),
        "92fe6ff2.1"
    );
}

#[test]
fn user_copies_match_name_and_contents() {
    let st = state(&format!(
        "tmpfs no\nuser {OURS}\nusha {OURS} {FIXTURE_CA_SHA256}\n\
         user 92fe6ff2.1\nusha 92fe6ff2.1 {FIXTURE_CA_SHA256}\n\
         user 0badc0de.0\nusha 0badc0de.0 {FIXTURE_CA_SHA256}\n\
         user 12345678.0\nusha 12345678.0 {OTHER_SHA}\nend\n"
    ));
    assert_eq!(
        user_copies(&st, &[ours_ref()]),
        [
            cref(OURS, FIXTURE_CA_SHA256),
            cref("92fe6ff2.1", FIXTURE_CA_SHA256)
        ]
    );
    // Our own copy keeps its name.
    assert_eq!(user_file_name("92fe6ff2", FIXTURE_CA_SHA256, &st), OURS);
    assert_eq!(
        user_file_name("92fe6ff2", FIXTURE_CA_SHA256, &DeviceCertState::default()),
        OURS
    );
}

#[test]
fn user_args_pass_names_as_arguments_only() {
    let plan = UserPlan {
        add: Some(UserAdd {
            staged: OURS.to_owned(),
            cert: cref("92fe6ff2.1", FIXTURE_CA_SHA256),
        }),
        remove: vec![cref("0badc0de.0", OTHER_SHA)],
    };
    let args = user_args(&plan, "5eed5eed5eed5eed");
    assert_eq!(args[..4], ["sh", "-c", USER_SH, "sh"]);
    assert_eq!(
        args[4..],
        [
            "5eed5eed5eed5eed",
            OURS,
            "92fe6ff2.1",
            FIXTURE_CA_SHA256,
            "0badc0de.0",
            OTHER_SHA
        ]
    );
    let none = user_args(
        &UserPlan {
            add: None,
            remove: vec![],
        },
        "5eed5eed5eed5eed",
    );
    assert_eq!(none[4..], ["5eed5eed5eed5eed", "-", "-", "-"]);
}

#[test]
fn user_output_says_whether_anything_changed() {
    let changed = parse_user_output(b"ok check user arguments\nok changed\ndone\n").unwrap();
    assert!(changed.changed && changed.failed.is_none());
    let same = parse_user_output(b"ok check user arguments\ndone\n").unwrap();
    assert!(!same.changed);
    let failed = parse_user_output(b"ok check user arguments\nfail enter user folder\n").unwrap();
    assert_eq!(failed.failed.as_deref(), Some("enter user folder"));
    assert!(!failed.changed);
    // A failure after a change still says it changed (Chrome is stopped).
    let partly =
        parse_user_output(b"ok remove user copies\nok changed\nfail write user copy\n").unwrap();
    assert!(partly.changed);
    assert_eq!(partly.failed.as_deref(), Some("write user copy"));
    assert!(parse_user_output(b"ok check user arguments\n").is_err());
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
#[should_panic(expected = "subject hash")]
#[cfg(debug_assertions)]
fn cert_file_name_wants_a_subject_hash() {
    cert_file_name("../x", &DeviceCertState::default());
}

#[test]
fn device_cert_accepts_one_pem_ca_certificate() {
    let cert = device_cert(FIXTURE.as_bytes()).unwrap();
    assert_eq!(cert.subject_hash, "92fe6ff2");
    assert_eq!(cert.sha256, FIXTURE_CA_SHA256);
    assert_eq!(cert.bytes, FIXTURE.as_bytes());
    assert_eq!(
        device_cert(format!("\n{FIXTURE}\n\n").as_bytes()).unwrap(),
        cert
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
/// `stat`, `sha256sum`, `id`, `pidof` and `ps` that log their calls and keep
/// fake `mountinfo` files and labels. zygote64 is pid 100, its children 101
/// (running) and 102 (exited meanwhile: no `/proc/102`).
#[cfg(unix)]
mod script {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const SYSTEM: [&str; 2] = ["00673b5b.0", "04f60c28.0"];
    const ROOT_MOUNT: &str = "20 1 253:0 / / ro - ext4 /dev/block/dm-0 ro\n";
    const SYS: &str = "/system/etc/security/cacerts";
    const APEX: &str = "/apex/com.android.conscrypt/cacerts";
    const PUSHED: &str = "/data/local/tmp/aemu-ca";
    const STAGING: &str = "/dev/aemu-ca";
    const CACERTS_LABEL: &str = "u:object_r:system_security_cacerts_file:s0";
    const USER_PARENT: &str = "/data/misc/user/0";
    const USER: &str = "/data/misc/user/0/cacerts-added";

    fn sha_of(body: &str) -> String {
        sha256_hex(body.as_bytes())
    }

    pub(super) struct Device {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        stubs: PathBuf,
        log: PathBuf,
        state: PathBuf,
        env: Vec<(String, String)>,
    }

    impl Device {
        /// `apex`: an API 34+ layout (the Conscrypt folder is a link to the
        /// system folder, so the fake "bind" shows the same files).
        pub(super) fn new(apex: bool) -> Device {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("root");
            let stubs = tmp.path().join("stubs");
            let state = tmp.path().join("state");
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
            std::fs::create_dir_all(root.join(&PUSHED[1..])).unwrap();
            std::fs::create_dir_all(root.join(&USER_PARENT[1..])).unwrap();
            std::fs::create_dir_all(root.join("dev")).unwrap();
            std::fs::create_dir_all(&stubs).unwrap();
            std::fs::create_dir_all(&state).unwrap();
            write_stubs(&stubs);
            Device {
                _tmp: tmp,
                root,
                stubs,
                log,
                state,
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

        /// Pushes `body` as `name` and returns its SHA-256.
        pub(super) fn push(&self, name: &str, body: &str) -> String {
            std::fs::write(self.path(PUSHED).join(name), body).unwrap();
            sha_of(body)
        }

        pub(super) fn add_mount(&self, pid: &str, line: &str) {
            let p = self.path(&format!("/proc/{pid}/mountinfo"));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let mut text = std::fs::read_to_string(&p).unwrap_or_default();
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
                .env("STUB_DIR", &self.state)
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

        /// Runs `inject.sh` with `(name, sha256)` pairs.
        pub(super) fn inject(&self, mode: &str, certs: &[(&str, &str)]) -> (String, i32) {
            let mut args = vec![mode, "MARK"];
            for (n, h) in certs {
                args.extend([*n, *h]);
            }
            self.run("sh-test", INJECT_SH, &args)
        }

        /// Runs `user.sh`: `add` is `(staged name, user name)` of the
        /// test CA; `remove` the `(name, sha256)` pairs to remove.
        pub(super) fn user(
            &self,
            add: Option<(&str, &str)>,
            remove: &[(&str, &str)],
        ) -> (String, i32) {
            let mut args = vec!["MARK"];
            match add {
                Some((staged, name)) => args.extend([staged, name, FIXTURE_CA_SHA256]),
                None => args.extend(["-", "-", "-"]),
            }
            for (n, h) in remove {
                args.extend([*n, *h]);
            }
            self.run("sh-test", USER_SH, &args)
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

        pub(super) fn read(&self, device_path: &str) -> String {
            std::fs::read_to_string(self.path(device_path)).unwrap()
        }

        pub(super) fn ours(&self) -> String {
            self.read(&format!("{STAGING}/ours"))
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
for t; do :; done
case "$1" in
  -t)
    case "$4" in *context=*) [ -z "${{MOUNT_NO_CONTEXT:-}}" ] || exit 1;; esac
    touch "$STUB_DIR/mounted"
    case "$4" in *context=*) echo "${{4##*context=}}" > "$STUB_DIR/label";; esac
    echo "90 1 0:99 / $t rw - tmpfs tmpfs rw" >> "$mi";;
  --bind|--rbind) echo "91 1 0:99 / $t rw - tmpfs tmpfs rw" >> "$mi";;
esac"#
            ),
        );
        write_script(
            dir,
            "umount",
            &format!(
                r#"echo "umount $* ns=${{AEMU_NS:-self}}" >> "$STUB_LOG"
[ -z "${{UMOUNT_FAIL:-}}" ] || exit 1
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
            r#"echo "chcon $*" >> "$STUB_LOG"
[ -z "${CHCON_FAIL:-}" ] || exit 1
echo "$1" > "$STUB_DIR/label""#,
        );
        write_script(dir, "chown", r#"echo "chown $*" >> "$STUB_LOG""#);
        write_script(dir, "restorecon", r#"echo "restorecon $*" >> "$STUB_LOG""#);
        // `stat -c %C`: labels of the tmpfs (after mount: tmpfs until
        // labelled) or $STAT_CONTEXT ("FAIL": stat fails). `stat -c '%u %a'`:
        // uid 0 unless the path is in $STAT_NONROOT, the real mode.
        write_script(
            dir,
            "stat",
            r#"echo "stat $*" >> "$STUB_LOG"
fmt=$2; shift 2
for p; do
  case "$fmt" in
    %C)
      case "$p" in
        */system/etc/security/cacerts*)
          if [ -f "$STUB_DIR/mounted" ]; then
            if [ -f "$STUB_DIR/label" ]; then cat "$STUB_DIR/label"; else echo u:object_r:tmpfs:s0; fi
            continue
          fi;;
      esac
      c=${STAT_CONTEXT:-u:object_r:system_security_cacerts_file:s0}
      [ "$c" = FAIL ] && exit 1
      echo "$c";;
    "%u %a")
      u=0
      case " ${STAT_NONROOT:-} " in *" $p "*) u=2000;; esac
      a=$(/usr/bin/stat -c %a "$p" 2>/dev/null || /usr/bin/stat -f %Lp "$p") || exit 1
      echo "$u $a";;
    *) exit 1;;
  esac
done"#,
        );
        // Real SHA-256, except a fake one for paths matching $SHA_BAD.
        write_script(
            dir,
            "sha256sum",
            r#"for p; do :; done
case "$p" in ${SHA_BAD:-/nonexistent/*}) echo "0000000000000000000000000000000000000000000000000000000000000000  $p"; exit 0;; esac
for b in /usr/bin/sha256sum /sbin/sha256sum /bin/sha256sum; do [ -x "$b" ] && exec "$b" "$@"; done
exec shasum -a 256 "$@""#,
        );
        write_script(dir, "id", "echo 0");
        write_script(
            dir,
            "pidof",
            r#"case "$1" in zygote64) echo 100;; *) exit 1;; esac"#,
        );
        write_script(
            dir,
            "ps",
            r#"case "$4" in
  100) printf '  PID\n  101\n  102\n';;
  101) printf '  103\n  104\n';;
esac"#,
        );
    }

    fn mounts(calls: &str) -> Vec<&str> {
        calls
            .lines()
            .filter(|l| l.starts_with("mount ") || l.starts_with("umount "))
            .collect()
    }

    /// A device with the test CA pushed; returns it and the CA's pair.
    fn pushed(apex: bool) -> Device {
        let dev = Device::new(apex);
        assert_eq!(dev.push(OURS, FIXTURE), FIXTURE_CA_SHA256);
        dev
    }

    const FX: (&str, &str) = (OURS, FIXTURE_CA_SHA256);

    #[test]
    fn inject_fixtures_match_the_script() {
        let dev = pushed(true);
        assert_eq!(
            dev.inject("rbind", &[FX]),
            (INJECT_OUT_API36_OK.to_owned(), 0)
        );
        let mut failing = pushed(true);
        failing.set("NSENTER_FAIL", "100");
        assert_eq!(
            failing.inject("rbind", &[FX]),
            (INJECT_OUT_NSENTER_FAILED.to_owned(), 87)
        );
    }

    #[test]
    fn status_fixtures_match_the_script() {
        let dev = Device::new(true);
        assert_eq!(dev.status(&[OURS]), CERT_STATUS_API36_FRESH);
        dev.push(OURS, FIXTURE);
        assert_eq!(dev.inject("rbind", &[FX]).1, 0);
        assert_eq!(dev.status(&[OURS]), CERT_STATUS_API36_INJECTED);
        let classic = pushed(false);
        assert_eq!(classic.inject("classic", &[FX]).1, 0);
        assert_eq!(classic.status(&[OURS]), CERT_STATUS_API33_INJECTED);
    }

    #[test]
    fn first_injection_mounts_once_and_binds_every_namespace() {
        let dev = pushed(true);
        assert_eq!(dev.inject("rbind", &[FX]).1, 0);
        let calls = dev.calls();
        let sys = dev.rooted(SYS);
        let apex = dev.rooted(APEX);
        assert_eq!(
            mounts(&calls),
            [
                format!(
                    "mount -t tmpfs -o nosuid,nodev,noexec,mode=0755,uid=0,gid=0,context={CACERTS_LABEL} tmpfs {sys} ns=self"
                ),
                format!("mount --rbind {sys} {apex} ns=self"),
                format!("mount --rbind {sys} {apex} ns=100"),
                format!("mount --rbind {sys} {apex} ns=101"),
            ]
        );
        // The child 102 exited meanwhile (no /proc/102): skipped, not a
        // failure.
        assert!(!calls.contains("/proc/102/"), "{calls}");
        // The context mount labelled everything: no chcon needed.
        assert!(!calls.contains("chcon"), "{calls}");
        assert!(calls.contains(&format!("chown 0:0 {sys} ")), "{calls}");
        assert_eq!(dev.store(), ["00673b5b.0", "04f60c28.0", OURS]);
        assert_eq!(dev.read(&format!("{SYS}/{OURS}")), FIXTURE);
        assert_eq!(dev.ours(), format!("{OURS}\n"));
        // Staged in the root-only folder; the pushed copy is gone.
        assert_eq!(dev.read(&format!("{STAGING}/{OURS}")), FIXTURE);
        assert!(!dev.path(PUSHED).join(OURS).exists());
        assert!(!dev.path(&format!("{STAGING}/base")).exists());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dev.path(STAGING))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn tmpfs_options_and_label_follow_the_source() {
        // Unreadable label: classic falls back to system_file, chcon labels.
        let mut classic = pushed(false);
        classic.set("STAT_CONTEXT", "FAIL");
        let (out, code) = classic.inject("classic", &[FX]);
        assert_eq!(code, 0, "{out}");
        let calls = classic.calls();
        let sys = classic.rooted(SYS);
        assert_eq!(
            mounts(&calls),
            [format!(
                "mount -t tmpfs -o nosuid,nodev,noexec,mode=0755,uid=0,gid=0 tmpfs {sys} ns=self"
            )]
        );
        assert!(
            calls.contains(&format!("chcon u:object_r:system_file:s0 {sys} {sys}/")),
            "{calls}"
        );
        // A label that isn't a plain type: the Conscrypt fallback, no
        // context= option.
        let mut odd = pushed(true);
        odd.set("STAT_CONTEXT", "u:object_r:bad-label:s0");
        assert_eq!(odd.inject("bind", &[FX]).1, 0);
        let calls = odd.calls();
        assert!(
            calls.contains("-o nosuid,nodev,noexec,mode=0755,uid=0,gid=0 tmpfs"),
            "{calls}"
        );
        assert!(
            calls.contains(&format!("chcon {CACERTS_LABEL} ")),
            "{calls}"
        );
        // Another valid label read from the source is used as is.
        let mut other = pushed(true);
        other.set("STAT_CONTEXT", "u:object_r:system_file:s0");
        assert_eq!(other.inject("bind", &[FX]).1, 0);
        assert!(
            other
                .calls()
                .contains(",context=u:object_r:system_file:s0 tmpfs")
        );
    }

    #[test]
    fn reapply_rewrites_files_without_remounting() {
        let dev = pushed(true);
        assert_eq!(dev.inject("rbind", &[FX]).1, 0);
        dev.calls();
        let body = "-----BEGIN CERTIFICATE-----\nnew\n";
        let sha = dev.push(OURS, body);
        let (out, code) = dev.inject("rbind", &[(OURS, &sha)]);
        assert_eq!(code, 0, "{out}");
        let calls = dev.calls();
        assert!(mounts(&calls).is_empty(), "{calls}");
        assert!(!calls.contains("nsenter"), "{calls}");
        assert!(!out.contains("mount tmpfs"), "{out}");
        assert_eq!(dev.read(&format!("{SYS}/{OURS}")), body);
        // A third run needs no push: the staged copy is used. Still one
        // tmpfs and one bind per namespace.
        assert_eq!(dev.inject("rbind", &[(OURS, &sha)]).1, 0);
        assert!(mounts(&dev.calls()).is_empty());
        for pid in ["self", "100", "101"] {
            let mi = dev.read(&format!("/proc/{pid}/mountinfo"));
            assert!(mi.lines().count() <= 3, "{pid}: {mi}");
        }
    }

    #[test]
    fn revoked_name_is_removed_from_ours() {
        let dev = pushed(true);
        let new = "1234abcd.0";
        let sha = dev.push(new, "-----BEGIN CERTIFICATE-----\nnew\n");
        assert_eq!(dev.inject("rbind", &[FX, (new, &sha)]).1, 0);
        assert_eq!(dev.ours(), format!("{OURS}\n{new}\n"));
        dev.calls();
        assert_eq!(dev.inject("rbind", &[(new, &sha)]).1, 0);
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
        let (out, code) = dev.inject("rbind", &[]);
        assert_eq!(code, 0, "{out}");
        assert!(out.ends_with("ok check conscrypt\ndone\n"), "{out}");
        assert!(mounts(&dev.calls()).is_empty());
    }

    #[test]
    fn rbind_used_on_35_and_bind_on_34() {
        for (mode, flag) in [("bind", "--bind"), ("rbind", "--rbind")] {
            let dev = pushed(true);
            assert_eq!(dev.inject(mode, &[FX]).1, 0);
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
        let dev = pushed(false);
        let (out, code) = dev.inject("classic", &[FX]);
        assert_eq!(code, 0, "{out}");
        let calls = dev.calls();
        assert_eq!(mounts(&calls).len(), 1, "{calls}");
        assert!(!calls.contains("nsenter"));
        assert!(!out.contains("bind"));
    }

    #[test]
    fn a_refused_context_mount_is_retried_without_it() {
        let mut dev = pushed(true);
        dev.set("MOUNT_NO_CONTEXT", "1");
        let (out, code) = dev.inject("rbind", &[FX]);
        assert_eq!(code, 0, "{out}");
        let calls = dev.calls();
        let sys = dev.rooted(SYS);
        let tmpfs: Vec<&str> = mounts(&calls)
            .into_iter()
            .filter(|l| l.starts_with("mount -t"))
            .collect();
        assert_eq!(
            tmpfs,
            [
                format!(
                    "mount -t tmpfs -o nosuid,nodev,noexec,mode=0755,uid=0,gid=0,context={CACERTS_LABEL} tmpfs {sys} ns=self"
                ),
                format!(
                    "mount -t tmpfs -o nosuid,nodev,noexec,mode=0755,uid=0,gid=0 tmpfs {sys} ns=self"
                ),
            ]
        );
        // Labelled by chcon instead, then checked.
        assert!(
            calls.contains(&format!("chcon {CACERTS_LABEL} {sys} ")),
            "{calls}"
        );
        assert!(out.contains("ok set labels\n"), "{out}");
    }

    #[test]
    fn a_pushed_folder_that_is_not_a_real_folder_is_refused() {
        // A link: root must not copy from or delete in another folder.
        let dev = Device::new(true);
        let pushed_dir = dev.path(PUSHED);
        std::fs::remove_dir(&pushed_dir).unwrap();
        let elsewhere = dev.path("/data/local/tmp/elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join(OURS), FIXTURE).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &pushed_dir).unwrap();
        let (out, code) = dev.inject("rbind", &[FX]);
        assert_eq!(code, 67, "{out}");
        assert!(out.ends_with("fail stage certificates\n"), "{out}");
        assert!(elsewhere.join(OURS).exists());
        assert!(!dev.path(&format!("{STAGING}/{OURS}")).exists());
        // A file.
        let dev = Device::new(true);
        std::fs::remove_dir(dev.path(PUSHED)).unwrap();
        std::fs::write(dev.path(PUSHED), "x").unwrap();
        assert_eq!(dev.inject("rbind", &[FX]).1, 67);
        // No pushed folder at all is fine when the copy is already staged.
        let dev = pushed(true);
        assert_eq!(dev.inject("rbind", &[FX]).1, 0);
        std::fs::remove_dir(dev.path(PUSHED)).unwrap();
        assert_eq!(dev.inject("rbind", &[FX]).1, 0);
    }

    #[test]
    fn a_stale_mount_in_a_namespace_is_replaced_not_stacked() {
        let dev = pushed(true);
        let apex = dev.rooted(APEX);
        dev.add_mount("101", &format!("70 20 0:50 / {apex} rw - tmpfs tmpfs rw\n"));
        assert_eq!(dev.inject("bind", &[FX]).1, 0);
        let calls = dev.calls();
        assert!(
            calls.contains(&format!("umount -l {apex} ns=101")),
            "{calls}"
        );
        let mi = dev.read("/proc/101/mountinfo");
        assert!(!mi.contains("0:50"), "{mi}");
        assert_eq!(mi.matches(&apex).count(), 1, "{mi}");
    }

    #[test]
    fn children_of_a_child_zygote_are_bound_too() {
        let dev = pushed(true);
        std::fs::write(dev.path("/proc/101/cmdline"), "webview_zygote\0--x\0").unwrap();
        dev.add_mount("103", ROOT_MOUNT);
        assert_eq!(dev.inject("rbind", &[FX]).1, 0);
        let calls = dev.calls();
        assert!(calls.contains("ns=103"), "{calls}");
        // 104 exited meanwhile: skipped.
        assert!(!calls.contains("/proc/104/"), "{calls}");
        // A plain app's children are not looked at.
        let plain = pushed(true);
        std::fs::write(plain.path("/proc/101/cmdline"), "com.example.app\0").unwrap();
        plain.add_mount("103", ROOT_MOUNT);
        assert_eq!(plain.inject("rbind", &[FX]).1, 0);
        assert!(!plain.calls().contains("ns=103"));
    }

    #[test]
    fn a_failure_on_a_fresh_tmpfs_unmounts_it() {
        let mut dev = pushed(true);
        dev.set("CHCON_FAIL", "1");
        dev.set("STAT_CONTEXT", "FAIL");
        let (out, code) = dev.inject("rbind", &[FX]);
        assert_eq!(code, 83, "{out}");
        assert!(out.ends_with("fail set labels\n"), "{out}");
        let calls = dev.calls();
        assert!(
            calls.contains(&format!("umount {} ns=self", dev.rooted(SYS))),
            "{calls}"
        );
        assert!(!calls.contains("--rbind"));
    }

    #[test]
    fn a_failed_roll_back_is_reported() {
        let mut dev = pushed(true);
        dev.set("CHCON_FAIL", "1");
        dev.set("STAT_CONTEXT", "FAIL");
        dev.set("UMOUNT_FAIL", "1");
        let (out, code) = dev.inject("rbind", &[FX]);
        assert_eq!(code, 83, "{out}");
        assert!(out.ends_with("fail set labels\nfail roll back\n"), "{out}");
        let report = parse_inject_output(out.as_bytes()).unwrap();
        assert_eq!(report.failed.as_deref(), Some("set labels"));
        assert!(report.rollback_failed);
    }

    #[test]
    fn a_wrong_hash_is_refused_before_anything_changes() {
        let dev = pushed(true);
        let (out, code) = dev.inject("rbind", &[(OURS, OTHER_SHA)]);
        assert_eq!(code, 68, "{out}");
        assert!(out.ends_with("fail check staged hashes\n"), "{out}");
        assert!(mounts(&dev.calls()).is_empty());
        assert!(!dev.path(&format!("{STAGING}/{OURS}")).exists());
        assert_eq!(dev.store(), SYSTEM);
    }

    #[test]
    fn a_wrong_hash_after_the_copy_rolls_back() {
        let mut dev = pushed(true);
        dev.set("SHA_BAD", "*/system/etc/security/cacerts/*");
        let (out, code) = dev.inject("rbind", &[FX]);
        assert_eq!(code, 82, "{out}");
        assert!(out.ends_with("fail check copied hashes\n"), "{out}");
        let calls = dev.calls();
        assert!(
            calls.contains(&format!("umount {} ns=self", dev.rooted(SYS))),
            "{calls}"
        );
        assert!(!dev.path(SYS).join(OURS).exists());
    }

    #[test]
    fn an_unsafe_staging_folder_is_refused() {
        // A link.
        let dev = pushed(true);
        let elsewhere = dev.path("/data/local/tmp/elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dev.path(STAGING)).unwrap();
        let (out, code) = dev.inject("rbind", &[FX]);
        assert_eq!(
            (code, out.ends_with("fail prepare staging\n")),
            (66, true),
            "{out}"
        );
        // A folder with a wider mode.
        let dev = pushed(true);
        std::fs::create_dir(dev.path(STAGING)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dev.path(STAGING), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert_eq!(dev.inject("rbind", &[FX]).1, 66);
        // A folder that isn't root's.
        let mut dev = pushed(true);
        std::fs::create_dir(dev.path(STAGING)).unwrap();
        std::fs::set_permissions(dev.path(STAGING), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let staging = dev.rooted(STAGING);
        dev.set("STAT_NONROOT", &staging);
        assert_eq!(dev.inject("rbind", &[FX]).1, 66);
        // A file.
        let dev = pushed(true);
        std::fs::write(dev.path(STAGING), "x").unwrap();
        assert_eq!(dev.inject("rbind", &[FX]).1, 66);
        assert!(mounts(&dev.calls()).is_empty());
    }

    #[test]
    fn a_live_child_that_cannot_be_entered_fails() {
        let mut dev = pushed(true);
        dev.set("NSENTER_FAIL", "101");
        let (out, code) = dev.inject("rbind", &[FX]);
        assert_eq!(code, 89, "{out}");
        assert!(out.ends_with("ok find zygote\nfail bind apps\n"), "{out}");
    }

    #[test]
    fn a_system_cert_under_our_name_is_never_replaced() {
        let dev = pushed(true);
        std::fs::write(dev.path(SYS).join(OURS), "system cert\n").unwrap();
        let (out, code) = dev.inject("rbind", &[FX]);
        assert_eq!(code, 78, "{out}");
        assert!(out.ends_with("fail check free names\n"), "{out}");
        assert_eq!(dev.read(&format!("{SYS}/{OURS}")), "system cert\n");
    }

    #[test]
    fn bad_arguments_and_missing_files_fail_early() {
        let dev = Device::new(true);
        let short = &FIXTURE_CA_SHA256[..63];
        let upper = FIXTURE_CA_SHA256.to_uppercase();
        for (args, code, step) in [
            (
                &["rbind", "MARK", "../x", FIXTURE_CA_SHA256][..],
                64,
                "check arguments",
            ),
            (&["rbind", "MARK", OURS][..], 64, "check arguments"),
            (
                &[
                    "rbind",
                    "MARK",
                    OURS,
                    FIXTURE_CA_SHA256,
                    OURS,
                    FIXTURE_CA_SHA256,
                ][..],
                64,
                "check arguments",
            ),
            (&["rbind", "MARK", OURS, short][..], 64, "check arguments"),
            (&["rbind", "MARK", OURS, &upper][..], 64, "check arguments"),
            (&["other", "MARK"][..], 64, "check arguments"),
            (
                &["rbind", "MARK", "1234abcd.0", FIXTURE_CA_SHA256][..],
                67,
                "stage certificates",
            ),
        ] {
            let (out, got) = dev.run("sh-test", INJECT_SH, args);
            assert_eq!(got, code, "{args:?}: {out}");
            assert!(out.ends_with(&format!("fail {step}\n")), "{out}");
        }
        // A link pushed in place of the certificate.
        let linked = Device::new(true);
        std::os::unix::fs::symlink("/etc/hosts", linked.path(PUSHED).join(OURS)).unwrap();
        assert_eq!(linked.inject("rbind", &[FX]).1, 67);
        let classic = pushed(false);
        let (out, code) = classic.inject("rbind", &[FX]);
        assert_eq!(code, 71, "{out}");
        assert!(mounts(&classic.calls()).is_empty());
    }

    #[test]
    fn the_test_root_is_ignored_in_production() {
        // `$0` is `sh` in every production call: AEMU_ROOT has no effect,
        // so the script works on the host's real paths, where an unprivileged
        // user can't create /dev/aemu-ca, and stops before changing anything.
        let uid = Command::new("id").arg("-u").output().unwrap().stdout;
        if String::from_utf8_lossy(&uid).trim() == "0" {
            return; // As root it could create /dev/aemu-ca on this host.
        }
        let dev = pushed(true);
        let (out, code) = dev.run("sh", INJECT_SH, &["rbind", "MARK", OURS, FIXTURE_CA_SHA256]);
        assert_eq!(code, 66, "{out}");
        assert!(mounts(&dev.calls()).is_empty());
        assert_eq!(dev.store(), SYSTEM);
        assert!(!dev.path(STAGING).exists());
        assert!(dev.path(PUSHED).join(OURS).exists());
    }

    /// A device whose staging folder holds the test CA (as after an
    /// install run).
    fn staged() -> Device {
        let dev = pushed(true);
        assert_eq!(dev.inject("rbind", &[FX]).1, 0);
        dev.calls();
        dev
    }

    fn user_file(dev: &Device) -> PathBuf {
        dev.path(&format!("{USER}/{OURS}"))
    }

    #[test]
    fn user_install_writes_the_copy_and_says_it_changed() {
        let dev = staged();
        let (out, code) = dev.user(Some((OURS, OURS)), &[]);
        assert_eq!(code, 0, "{out}");
        assert!(out.ends_with("ok changed\ndone\n"), "{out}");
        assert_eq!(std::fs::read_to_string(user_file(&dev)).unwrap(), FIXTURE);
        let calls = dev.calls();
        assert!(calls.contains("chown system:system"), "{calls}");
        assert!(calls.contains("restorecon"), "{calls}");
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dev.path(USER)), 0o755);
        assert_eq!(mode(&user_file(&dev)), 0o644);
        // No temporary file is left.
        let names: Vec<String> = std::fs::read_dir(dev.path(USER))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [OURS]);
        // The status script sees it.
        let st = parse_status(dev.status(&[OURS]).as_bytes()).unwrap();
        assert_eq!(
            st.user_sha256,
            [(OURS.to_owned(), FIXTURE_CA_SHA256.to_owned())]
        );
    }

    #[test]
    fn user_install_is_idempotent_and_adopts_an_identical_copy() {
        let dev = staged();
        // Put there by hand, same bytes (the owner's manual fix).
        std::fs::create_dir_all(dev.path(USER)).unwrap();
        std::fs::write(user_file(&dev), FIXTURE).unwrap();
        let (out, code) = dev.user(Some((OURS, OURS)), &[]);
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains("ok changed"), "{out}");
        assert!(out.ends_with("done\n"), "{out}");
        assert!(!dev.calls().contains("restorecon"));
    }

    #[test]
    fn a_foreign_file_under_our_user_name_is_never_replaced() {
        let dev = staged();
        std::fs::create_dir_all(dev.path(USER)).unwrap();
        std::fs::write(user_file(&dev), "the user's CA\n").unwrap();
        // Refused as arguments: the name to add is also to be removed.
        let (out, code) = dev.user(Some((OURS, OURS)), &[(OURS, FIXTURE_CA_SHA256)]);
        assert_eq!(code, 64, "{out}");
        let (out, code) = dev.user(Some((OURS, OURS)), &[]);
        assert_eq!(code, 70, "{out}");
        assert!(out.ends_with("fail check user name\n"), "{out}");
        assert_eq!(
            std::fs::read_to_string(user_file(&dev)).unwrap(),
            "the user's CA\n"
        );
    }

    #[test]
    fn user_remove_only_removes_matching_copies() {
        let dev = Device::new(true);
        std::fs::create_dir_all(dev.path(USER)).unwrap();
        std::fs::write(user_file(&dev), FIXTURE).unwrap();
        let other = dev.path(&format!("{USER}/0badc0de.0"));
        std::fs::write(&other, "the user's CA\n").unwrap();
        let (out, code) = dev.user(
            None,
            &[(OURS, FIXTURE_CA_SHA256), ("0badc0de.0", FIXTURE_CA_SHA256)],
        );
        assert_eq!(code, 0, "{out}");
        assert!(out.ends_with("ok changed\ndone\n"), "{out}");
        assert!(!user_file(&dev).exists());
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "the user's CA\n");
        // Nothing left of ours: no change.
        let (out, code) = dev.user(None, &[(OURS, FIXTURE_CA_SHA256)]);
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains("ok changed"), "{out}");
        // A link under our name is left alone too.
        std::os::unix::fs::symlink(dev.path("/etc/x"), user_file(&dev)).unwrap();
        let (out, _) = dev.user(None, &[(OURS, FIXTURE_CA_SHA256)]);
        assert!(!out.contains("ok changed"), "{out}");
        assert!(std::fs::symlink_metadata(user_file(&dev)).is_ok());
    }

    #[test]
    fn removing_without_a_user_store_changes_nothing() {
        let dev = Device::new(true);
        let (out, code) = dev.user(None, &[(OURS, FIXTURE_CA_SHA256)]);
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains("ok changed"), "{out}");
        assert!(!dev.path(USER).exists());
    }

    #[test]
    fn user_store_write_refuses_a_symlinked_parent() {
        // `/data/misc/user/0` is a link: nothing is written through it.
        let dev = staged();
        let parent = dev.path(USER_PARENT);
        std::fs::remove_dir(&parent).unwrap();
        let elsewhere = dev.path("/data/local/tmp/elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &parent).unwrap();
        let (out, code) = dev.user(Some((OURS, OURS)), &[]);
        assert_eq!(code, 66, "{out}");
        assert!(out.ends_with("fail enter user folder\n"), "{out}");
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
        // `cacerts-added` is a link.
        let dev = staged();
        let elsewhere = dev.path("/data/local/tmp/elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dev.path(USER)).unwrap();
        let (out, code) = dev.user(Some((OURS, OURS)), &[]);
        assert_eq!(code, 67, "{out}");
        assert!(out.ends_with("fail enter user store\n"), "{out}");
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
        // A link in place of the copy is never written through.
        let dev = staged();
        std::fs::create_dir_all(dev.path(USER)).unwrap();
        let target = dev.path("/data/local/tmp/target");
        std::os::unix::fs::symlink(&target, user_file(&dev)).unwrap();
        assert_eq!(dev.user(Some((OURS, OURS)), &[]).1, 70);
        assert!(!target.exists());
        // The script text: enters each folder with `cd -P`, checks `pwd -P`,
        // writes a temporary name and moves it into place.
        for part in ["cd -P", "pwd -P", ".new", "mv -f"] {
            assert!(USER_SH.contains(part), "{part}");
        }
    }

    #[test]
    fn user_install_needs_the_staged_copy() {
        // Nothing staged (no install run before): refused, nothing written.
        let dev = Device::new(true);
        let (out, code) = dev.user(Some((OURS, OURS)), &[]);
        assert_eq!(code, 69, "{out}");
        assert!(out.ends_with("fail check staged copy\n"), "{out}");
        assert!(!user_file(&dev).exists());
        // Bad arguments.
        for args in [
            &["MARK", "../x", OURS, FIXTURE_CA_SHA256][..],
            &["MARK", OURS, OURS][..],
            &["MARK", "-", OURS, FIXTURE_CA_SHA256][..],
            &["MARK", "-", "-", "-", OURS][..],
            &["MARK", "-", "-", "-", OURS, "x"][..],
        ] {
            let (out, code) = dev.run("sh-test", USER_SH, args);
            assert_eq!(code, 64, "{args:?}: {out}");
        }
    }
}
