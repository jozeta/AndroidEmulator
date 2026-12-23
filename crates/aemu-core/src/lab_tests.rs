//! Tests of `lab.rs` (M7 T31).
#![allow(clippy::indexing_slicing)]

use super::*;
use crate::workspace::{NewWorkspace, WorkspaceProxy, WorkspaceScripts, WorkspaceStore};
use aemu_platform::AppPaths;

const SALT: &str = "00112233445566778899aabbccddeeff";
const AWS: &str = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value

fn hex_sha256(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A pack's JSON with `challenges` (each a JSON object's text).
fn pack_json(challenges: &[String]) -> String {
    format!(
        r#"{{"format":1,"title":"Lab","author":"a","description":"d","salt":"{SALT}","apps":[{{"name":"Allsafe","link":"https://example.com/a.apk","note":"n"}}],"challenges":[{}]}}"#,
        challenges.join(",")
    )
}

fn challenge(id: &str, flag: &str) -> String {
    format!(
        r#"{{"id":"{id}","title":"Challenge {id}","description":"Find it","flag_sha256":"{}","flag_format":"FLAG\\{{[^}}]+\\}}","hints":["one","two","three"]}}"#,
        flag_hash(SALT, id, flag)
    )
}

fn pack() -> LabPack {
    parse_pack(
        pack_json(&[
            challenge("c1", "FLAG{first-long-random}"),
            challenge("c2", "FLAG{second-long-random}"),
        ])
        .as_bytes(),
    )
    .unwrap()
}

fn invalid(r: Result<LabPack, LabError>) -> bool {
    matches!(r, Err(LabError::Invalid(_)))
}

#[test]
fn pack_with_flag_key_refused() {
    let p = br#"{"format":1,"title":"t","author":"a","description":"","salt":"00112233445566778899aabbccddeeff","apps":[],"challenges":[{"id":"c1","title":"x","description":"","flag_sha256":"00","hints":[],"flag":"FLAG{x}"}]}"#;
    assert!(matches!(parse_pack(p), Err(LabError::PlaintextFlag)));
    // At any depth, in any case, also inside an app or an unknown key.
    let deep = pack_json(&[challenge("c1", "FLAG{a}")]).replace(
        r#""note":"n""#,
        r#""note":"n","extra":{"list":[{"Flag":"x"}]}"#,
    );
    assert!(matches!(
        parse_pack(deep.as_bytes()),
        Err(LabError::PlaintextFlag)
    ));
    // flag_sha256 and flag_format are not a flag key.
    assert!(parse_pack(pack_json(&[challenge("c1", "FLAG{a}")]).as_bytes()).is_ok());
}

#[test]
fn flag_hash_is_salted_with_id_and_trimmed() {
    assert_eq!(
        flag_hash("00112233445566778899aabbccddeeff", "c1", "  FLAG{abc}\n"),
        hex_sha256(b"00112233445566778899aabbccddeeff:c1:FLAG{abc}")
    );
    // Another id or salt gives another hash.
    assert_ne!(
        flag_hash(SALT, "c1", "FLAG{abc}"),
        flag_hash(SALT, "c2", "FLAG{abc}")
    );
    assert_ne!(
        flag_hash(SALT, "c1", "FLAG{abc}"),
        flag_hash("ffeeddccbbaa99887766554433221100", "c1", "FLAG{abc}")
    );
    let h = flag_hash(SALT, "c1", "x");
    assert_eq!(h.len(), 64);
    assert!(h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
}

fn new_workspace(store: &WorkspaceStore) -> crate::workspace::WorkspaceId {
    store
        .create(
            "Lab",
            NewWorkspace {
                device: None,
                start_snapshot: None,
                identity: None,
                ca_installed: false,
                proxy: WorkspaceProxy {
                    on: false,
                    upstream: None,
                    accept_invalid_upstream: false,
                    block_quic: true,
                },
                scripts: WorkspaceScripts {
                    rules: Vec::new(),
                    intercept: crate::InterceptSettings::default(),
                    frida: Vec::new(),
                },
            },
        )
        .unwrap()
        .id
}

struct Fx {
    dir: tempfile::TempDir,
    store: WorkspaceStore,
}

fn fx() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    paths.ensure_dirs().unwrap();
    let store = WorkspaceStore::new(&paths);
    Fx { dir, store }
}

impl Fx {
    /// A pack file on disk with `text`.
    fn pack_file(&self, name: &str, text: &str) -> std::path::PathBuf {
        let p = self.dir.path().join(name);
        std::fs::write(&p, text).unwrap();
        p
    }
}

#[test]
fn typed_flag_text_never_stored() {
    let f = fx();
    let id = new_workspace(&f.store);
    let src = f.pack_file(
        "lab.aemulab",
        &pack_json(&[challenge("c1", "FLAG{first-long-random}")]),
    );
    f.store.load_lab(&id, &src).unwrap();
    let wrong = "FLAG{wrong-guess-typed}";
    let right = "FLAG{first-long-random}";
    let (check, view) = f
        .store
        .submit_flag(&id, "c1", &crate::SecretText::new(wrong.into()))
        .unwrap();
    assert_eq!(check, FlagCheck::LooksLikeFlag);
    assert_eq!(view.progress.challenges[0].attempts, 1);
    assert!(view.progress.challenges[0].solved_at.is_none());
    let (check, view) = f
        .store
        .submit_flag(&id, "c1", &crate::SecretText::new(format!("  {right}\n")))
        .unwrap();
    assert_eq!(check, FlagCheck::Correct);
    assert_eq!(view.progress.challenges[0].attempts, 2);
    assert!(view.progress.challenges[0].solved_at.is_some());
    // The file holds counts and the hash, never the typed text.
    let bytes = std::fs::read(f.store.dir_of(&id).join(LAB_FILE)).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(wrong));
    assert!(!text.contains(right));
    assert!(!text.contains("wrong-guess"));
    assert!(!text.contains("first-long-random"));
    // Read back: the same progress.
    assert_eq!(f.store.lab(&id).unwrap().unwrap(), view);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(f.store.dir_of(&id).join(LAB_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[cfg(unix)]
#[test]
fn lab_file_never_through_a_link_and_pack_must_be_a_plain_file() {
    let f = fx();
    let id = new_workspace(&f.store);
    let src = f.pack_file("lab.aemulab", &pack_json(&[challenge("c1", "FLAG{a}")]));
    // A link to a pack is refused: only a plain file is read.
    let link = f.dir.path().join("link.aemulab");
    std::os::unix::fs::symlink(&src, &link).unwrap();
    assert!(f.store.load_lab(&id, &link).is_err());
    assert!(f.store.lab(&id).unwrap().is_none());
    // A link where lab.json goes is refused, never followed.
    let elsewhere = f.dir.path().join("elsewhere.json");
    std::fs::write(&elsewhere, b"keep").unwrap();
    std::os::unix::fs::symlink(&elsewhere, f.store.dir_of(&id).join(LAB_FILE)).unwrap();
    assert!(f.store.load_lab(&id, &src).is_err());
    assert!(f.store.lab(&id).is_err());
    assert_eq!(std::fs::read(&elsewhere).unwrap(), b"keep");
}

#[test]
fn pack_over_1_mib_refused_before_parsing() {
    let f = fx();
    let id = new_workspace(&f.store);
    let big = pack_json(&[challenge("c1", "FLAG{a}")]).replace(
        r#""description":"d""#,
        &format!(
            r#""description":"d","pad":"{}""#,
            "x".repeat(MAX_PACK_BYTES)
        ),
    );
    assert!(matches!(
        parse_pack(big.as_bytes()),
        Err(LabError::TooLarge(_))
    ));
    let src = f.pack_file("big.aemulab", &big);
    assert!(f.store.load_lab(&id, &src).is_err());
    assert!(f.store.lab(&id).unwrap().is_none());
}

#[test]
fn reloading_a_pack_keeps_progress_of_unchanged_challenges() {
    let f = fx();
    let id = new_workspace(&f.store);
    let src = f.pack_file(
        "a.aemulab",
        &pack_json(&[challenge("c1", "FLAG{a}"), challenge("c2", "FLAG{b}")]),
    );
    f.store.load_lab(&id, &src).unwrap();
    f.store
        .submit_flag(&id, "c1", &crate::SecretText::new("FLAG{a}".into()))
        .unwrap();
    f.store
        .submit_flag(&id, "c2", &crate::SecretText::new("FLAG{b}".into()))
        .unwrap();
    // c2's flag changed: its progress starts again; c1's is kept.
    let src = f.pack_file(
        "b.aemulab",
        &pack_json(&[challenge("c1", "FLAG{a}"), challenge("c2", "FLAG{new}")]),
    );
    let view = f.store.load_lab(&id, &src).unwrap();
    assert!(view.progress.challenges[0].solved_at.is_some());
    assert!(view.progress.challenges[1].solved_at.is_none());
    assert_eq!(view.progress.challenges[1].attempts, 0);
}

#[test]
fn newer_format_refused_made_for_newer_version() {
    let p = pack_json(&[challenge("c1", "FLAG{a}")]).replace(r#""format":1"#, r#""format":2"#);
    let e = parse_pack(p.as_bytes()).unwrap_err();
    assert!(matches!(e, LabError::NewerFormat(2)));
    assert!(e.to_string().starts_with("Made for a newer version"));
    // Format 0, a missing or a non-number one is no pack.
    for f in [r#""format":0"#, r#""format":"1""#, r#""x":1"#] {
        let p = pack_json(&[challenge("c1", "FLAG{a}")]).replace(r#""format":1"#, f);
        assert!(invalid(parse_pack(p.as_bytes())), "{f}");
    }
    // A newer lab.json too.
    let mut view = LabView::new(pack());
    view.progress.challenges[0].attempts = 3;
    let json = String::from_utf8(view.to_json().unwrap()).unwrap();
    let newer = json.replacen("\"version\": 1", "\"version\": 9", 1);
    assert_ne!(json, newer);
    assert!(matches!(
        LabView::from_json(newer.as_bytes()),
        Err(LabError::NewerFormat(9))
    ));
}

#[test]
fn ids_unique_and_pattern() {
    assert!(
        parse_pack(pack_json(&[challenge("a-1", "F"), challenge("b9", "F")]).as_bytes()).is_ok()
    );
    let thirty_two = "a".repeat(32);
    assert!(parse_pack(pack_json(&[challenge(&thirty_two, "F")]).as_bytes()).is_ok());
    for bad in ["", "C1", "c_1", "c 1", "c1/..", "é", &"a".repeat(33)] {
        assert!(
            invalid(parse_pack(pack_json(&[challenge(bad, "F")]).as_bytes())),
            "{bad:?}"
        );
    }
    let dup = pack_json(&[challenge("c1", "F"), challenge("c1", "G")]);
    let e = parse_pack(dup.as_bytes()).unwrap_err();
    assert!(e.to_string().contains("c1"), "{e}");
    // No challenge at all is no lab.
    assert!(invalid(parse_pack(pack_json(&[]).as_bytes())));
}

fn with_hints(hints: &[String]) -> String {
    let list: Vec<String> = hints.iter().map(|h| format!("\"{h}\"")).collect();
    pack_json(&[challenge("c1", "F")]).replace(
        r#""hints":["one","two","three"]"#,
        &format!(r#""hints":[{}]"#, list.join(",")),
    )
}

#[test]
fn caps_challenges_hints_descriptions() {
    // 200 challenges are fine, 201 are not.
    let many: Vec<String> = (0..MAX_CHALLENGES)
        .map(|i| challenge(&format!("c{i}"), "F"))
        .collect();
    assert_eq!(
        parse_pack(pack_json(&many).as_bytes())
            .unwrap()
            .challenges
            .len(),
        200
    );
    let mut over = many.clone();
    over.push(challenge("c-over", "F"));
    assert!(invalid(parse_pack(pack_json(&over).as_bytes())));
    // 3 hints of 2 KiB each, not 4 and not 2 KiB + 1.
    let hint = "h".repeat(MAX_HINT);
    assert!(parse_pack(with_hints(&[hint.clone(), hint.clone(), hint.clone()]).as_bytes()).is_ok());
    assert!(invalid(parse_pack(
        with_hints(&["a".into(), "b".into(), "c".into(), "d".into()]).as_bytes()
    )));
    assert!(invalid(parse_pack(
        with_hints(&[format!("{hint}h")]).as_bytes()
    )));
    // Descriptions of 8 KiB, the lab's and a challenge's.
    let desc = "d".repeat(MAX_DESCRIPTION);
    let ok = pack_json(&[challenge("c1", "F")]).replace(
        r#""description":"Find it""#,
        &format!(r#""description":"{desc}""#),
    );
    assert!(parse_pack(ok.as_bytes()).is_ok());
    let long = pack_json(&[challenge("c1", "F")]).replace(
        r#""description":"Find it""#,
        &format!(r#""description":"{desc}d""#),
    );
    assert!(invalid(parse_pack(long.as_bytes())));
    let long = pack_json(&[challenge("c1", "F")]).replace(
        r#""description":"d""#,
        &format!(r#""description":"{desc}d""#),
    );
    assert!(invalid(parse_pack(long.as_bytes())));
    // A flag hash that isn't 64 hex digits.
    let short = pack_json(&[challenge("c1", "F")]).replace(&flag_hash(SALT, "c1", "F"), "00");
    assert!(invalid(parse_pack(short.as_bytes())));
    // Upper-case hex is read as lower case.
    let upper = pack_json(&[challenge("c1", "F")]).replace(
        &flag_hash(SALT, "c1", "F"),
        &flag_hash(SALT, "c1", "F").to_uppercase(),
    );
    let p = parse_pack(upper.as_bytes()).unwrap();
    assert_eq!(check_flag(&p, "c1", "F"), FlagCheck::Correct);
}

#[test]
fn salt_at_least_32_hex() {
    let with_salt = |salt: &str| pack_json(&[challenge("c1", "F")]).replace(SALT, salt);
    assert!(parse_pack(with_salt(&"a".repeat(32)).as_bytes()).is_ok());
    assert!(parse_pack(with_salt(&"ab".repeat(32)).as_bytes()).is_ok());
    for bad in [
        "a".repeat(31),
        "g".repeat(32),
        String::new(),
        "a".repeat(129),
    ] {
        assert!(invalid(parse_pack(with_salt(&bad).as_bytes())), "{bad}");
    }
}

#[test]
fn flag_format_compiled_with_1_mib_limit() {
    let with_format = |f: &str| {
        pack_json(&[challenge("c1", "F")]).replace(
            r#""flag_format":"FLAG\\{[^}]+\\}""#,
            &format!(r#""flag_format":"{f}""#),
        )
    };
    // Compiles under the regex crate's default limits, not under 1 MiB.
    let heavy = r"\\w{100}";
    let raw = heavy.replace("\\\\", "\\");
    assert!(regex::Regex::new(&raw).is_ok());
    assert!(invalid(parse_pack(with_format(heavy).as_bytes())));
    // Not a regex, or too long.
    assert!(invalid(parse_pack(with_format("FLAG(").as_bytes())));
    assert!(invalid(parse_pack(
        with_format(&"a".repeat(MAX_FLAG_FORMAT + 1)).as_bytes()
    )));
    // None is fine.
    let none =
        pack_json(&[challenge("c1", "F")]).replace(r#","flag_format":"FLAG\\{[^}]+\\}""#, "");
    assert_eq!(
        parse_pack(none.as_bytes()).unwrap().challenges[0].flag_format,
        None
    );
}

#[test]
fn flag_format_never_accepts() {
    let p = pack();
    assert_eq!(
        check_flag(&p, "c1", "FLAG{first-long-random}"),
        FlagCheck::Correct
    );
    assert_eq!(
        check_flag(&p, "c1", " FLAG{nope} "),
        FlagCheck::LooksLikeFlag
    );
    assert_eq!(check_flag(&p, "c1", "nope"), FlagCheck::Wrong);
    // The whole text must look like one.
    assert_eq!(check_flag(&p, "c1", "x FLAG{nope}"), FlagCheck::Wrong);
    // Another challenge's flag is not this one's.
    assert_eq!(
        check_flag(&p, "c1", "FLAG{second-long-random}"),
        FlagCheck::LooksLikeFlag
    );
    assert_eq!(
        check_flag(&p, "nope", "FLAG{first-long-random}"),
        FlagCheck::Wrong
    );
    // A format that matches anything still accepts nothing.
    let mut any = p.clone();
    any.challenges[0].flag_format = Some(".+".into());
    assert_eq!(check_flag(&any, "c1", "anything"), FlagCheck::LooksLikeFlag);
    assert_eq!(LOOKS_LIKE_FLAG, "Looks like a flag, but it's not this one");
}

#[test]
fn use_as_highlight_adds_regex_word() {
    let p = pack();
    let format = p.challenges[0].flag_format.clone().unwrap();
    let words = crate::highlights::with_flag_format(&[], &format).unwrap();
    assert_eq!(words.len(), 1);
    assert_eq!(words[0].pattern, format);
    assert!(words[0].regex && words[0].on);
    assert!(crate::highlights::word_problem(&words[0]).is_none());
    // Once only.
    let again = crate::highlights::with_flag_format(&words, &format).unwrap();
    assert_eq!(again, words);
    // A full list, or a pattern Highlights can't use, is refused.
    let full: Vec<crate::HighlightWord> = (0..crate::highlights::MAX_WORDS)
        .map(|i| {
            let mut w = words[0].clone();
            w.pattern = format!("w{i}");
            w.regex = false;
            w
        })
        .collect();
    assert!(crate::highlights::with_flag_format(&full, &format).is_err());
    assert!(crate::highlights::with_flag_format(&[], "a*").is_err());
}

#[test]
fn unknown_keys_ignored() {
    let p = pack_json(&[challenge("c1", "F")])
        .replacen('{', r#"{"future":{"nested":[1,2]},"#, 1)
        .replace(r#""id":"c1""#, r#""id":"c1","points":100"#)
        .replace(r#""note":"n""#, r#""note":"n","icon":"x.png""#);
    let p = parse_pack(p.as_bytes()).unwrap();
    assert_eq!(p.challenges.len(), 1);
    assert_eq!(p.apps[0].name, "Allsafe");
}

#[test]
fn hints_reveal_in_order() {
    let mut view = LabView::new(pack());
    assert_eq!(view.reveal_hint("c1").unwrap(), 0);
    assert_eq!(view.reveal_hint("c1").unwrap(), 1);
    assert_eq!(view.reveal_hint("c1").unwrap(), 2);
    assert!(view.reveal_hint("c1").is_err(), "no fourth hint");
    assert_eq!(view.progress.challenges[0].hints_revealed, 3);
    assert_eq!(view.revealed_hints("c1"), ["one", "two", "three"]);
    assert_eq!(view.progress.challenges[1].hints_revealed, 0);
    assert!(view.revealed_hints("c2").is_empty());
    assert!(view.reveal_hint("nope").is_err());
    // Through the store: the count is saved.
    let f = fx();
    let id = new_workspace(&f.store);
    let src = f.pack_file("a.aemulab", &pack_json(&[challenge("c1", "F")]));
    f.store.load_lab(&id, &src).unwrap();
    let (index, view) = f.store.reveal_hint(&id, "c1").unwrap();
    assert_eq!(index, 0);
    assert_eq!(view.progress.challenges[0].hints_revealed, 1);
    assert_eq!(
        f.store.lab(&id).unwrap().unwrap().progress.challenges[0].hints_revealed,
        1
    );
    // A lab.json claiming more hints than the challenge has is refused.
    let mut json: serde_json::Value = serde_json::from_slice(&view.to_json().unwrap()).unwrap();
    json["progress"][0]["hints_revealed"] = 4.into();
    assert!(LabView::from_json(&serde_json::to_vec(&json).unwrap()).is_err());
}

#[test]
fn notes_cut_at_cap_and_kept_per_challenge() {
    let mut view = LabView::new(pack());
    assert!(!view.set_notes("c2", "found it in prefs").unwrap());
    assert_eq!(view.progress.challenges[1].notes, "found it in prefs");
    let long = "n".repeat(MAX_CHALLENGE_NOTES + 10);
    assert!(view.set_notes("c1", &long).unwrap());
    assert_eq!(view.progress.challenges[0].notes.len(), MAX_CHALLENGE_NOTES);
    assert!(view.set_notes("nope", "x").is_err());
    let back = LabView::from_json(&view.to_json().unwrap()).unwrap();
    assert_eq!(back, view);
}

fn draft() -> PackDraft {
    PackDraft {
        title: "Allsafe".into(),
        author: "Teacher".into(),
        description: "Three challenges".into(),
        apps: vec![LabApp {
            name: "Allsafe".into(),
            link: "https://example.com/allsafe.apk".into(),
            note: String::new(),
        }],
        challenges: vec![
            DraftChallenge {
                id: "c1".into(),
                title: "Insecure logging".into(),
                description: String::new(),
                flag_format: Some(r"FLAG\{[^}]+\}".into()),
                hints: vec!["Look at logcat".into()],
            },
            DraftChallenge {
                id: "c2".into(),
                title: "Hardcoded".into(),
                description: String::new(),
                flag_format: None,
                hints: vec![],
            },
        ],
        flags: vec![
            zeroize::Zeroizing::new("FLAG{9f3b2c71e0a84d55}".into()),
            zeroize::Zeroizing::new(" secret-hardcoded-0c1d2e ".into()),
        ],
    }
}

#[test]
fn draft_flags_zeroized_after_save() {
    let mut d = draft();
    let debug = format!("{d:?}");
    assert!(!debug.contains("9f3b2c71"), "{debug}");
    assert!(!debug.contains("hardcoded-0c1d2e"), "{debug}");
    let pack = hash_draft(&mut d).unwrap();
    // Every flag was wiped and dropped from the draft.
    assert!(d.flags.is_empty());
    // A fresh random 16-byte salt, as 32 hex digits.
    assert_eq!(pack.salt.len(), 32);
    assert!(pack.salt.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(build_pack(draft()).unwrap().salt, pack.salt);
    assert_eq!(
        check_flag(&pack, "c1", "FLAG{9f3b2c71e0a84d55}"),
        FlagCheck::Correct
    );
    assert_eq!(
        check_flag(&pack, "c2", "secret-hardcoded-0c1d2e"),
        FlagCheck::Correct
    );
    // A failed build wipes them too.
    let mut bad = draft();
    bad.flags.pop();
    assert!(hash_draft(&mut bad).is_err());
    assert!(bad.flags.is_empty());
    let mut empty = draft();
    empty.flags[1] = zeroize::Zeroizing::new("   ".into());
    assert!(hash_draft(&mut empty).is_err());
    assert!(empty.flags.is_empty());
    // A flag that doesn't fit its own format is refused (without quoting it).
    let mut off = draft();
    off.flags[0] = zeroize::Zeroizing::new("flag-without-braces".into());
    let e = hash_draft(&mut off).unwrap_err();
    assert!(!e.to_string().contains("without-braces"), "{e}");
}

#[test]
fn saved_pack_owner_only_and_holds_no_plaintext() {
    let f = fx();
    let dest = f.dir.path().join("allsafe.aemulab");
    let pack = save_pack(draft(), &dest).unwrap();
    let bytes = std::fs::read(&dest).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains("9f3b2c71e0a84d55"));
    assert!(!text.contains("hardcoded-0c1d2e"));
    assert!(!text.contains("\"flag\""));
    // It loads as itself.
    assert_eq!(parse_pack(&bytes).unwrap(), pack);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A link at the destination is replaced, never followed.
        let target = f.dir.path().join("target.txt");
        std::fs::write(&target, b"keep").unwrap();
        let link = f.dir.path().join("link.aemulab");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        save_pack(draft(), &link).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
    }
}

#[test]
fn write_up_goes_through_secret_preview() {
    let mut view = LabView::new(pack());
    view.submit(
        "c1",
        "FLAG{first-long-random}",
        time::macros::datetime!(2026-12-21 14:05 UTC),
    )
    .unwrap();
    view.reveal_hint("c1").unwrap();
    view.set_notes("c1", "Read the logs.").unwrap();
    view.set_notes("c2", &format!("key was {AWS}")).unwrap();
    let preview = write_up_preview(&view);
    assert_eq!(preview.secret_looking.len(), 1, "{preview:?}");
    assert_eq!(preview.labels.len(), 1);
    assert!(!preview.labels[0].contains(AWS));
    let md = write_up(&view.pack, &view.progress);
    assert!(!md.contains(AWS));
    assert!(md.contains("[left out: looks like"));
    // In challenge order, with status, solved time (24-hour), hints and notes.
    let c1 = md.find("Challenge c1").unwrap();
    let c2 = md.find("Challenge c2").unwrap();
    assert!(c1 < c2);
    assert!(md.contains("Solved"));
    assert!(md.contains("Open"));
    assert!(md.contains("Hints used: 1 of 3"));
    assert!(md.contains("Read the logs."));
    assert!(!md.contains("AM") && !md.contains("PM"));
    // Ticked: it goes in.
    let n = preview.secret_looking[0].0;
    assert!(write_up_with(&view, &[n]).contains(AWS));
    // Never a flag or a hash.
    assert!(!md.contains("first-long-random"));
    assert!(!md.contains(&view.pack.challenges[0].flag_sha256));
}

/// The pack's own text is escaped: a title can't add Markdown or HTML.
#[test]
fn write_up_escapes_pack_text() {
    let mut p = pack();
    p.challenges[0].title = "<img src=x onerror=alert(1)> [x](javascript:y)".into();
    let md = write_up(&p, &LabView::new(p.clone()).progress);
    // Markdown and HTML characters are escaped, never active.
    assert!(md.contains("\\<img"), "{md}");
    assert!(!md.contains(" <img"));
    assert!(!md.contains("](javascript"));
}

#[test]
fn debug_shows_lengths_only() {
    let mut view = LabView::new(pack());
    view.set_notes("c1", "private note text").unwrap();
    let flag = crate::SecretText::new("FLAG{typed-secret}".into());
    let cmd = crate::WorkspaceCommand::SubmitFlag {
        id: "0123456789abcdef".into(),
        challenge: "c1".into(),
        flag,
    };
    let texts = [
        format!("{cmd:?}"),
        format!("{view:?}"),
        format!("{:?}", LabUpdate::Loaded(view.clone())),
        format!("{:?}", view.pack),
        format!("{:?}", view.progress),
        format!("{:?}", draft()),
        format!(
            "{:?}",
            crate::WorkspaceCommand::SetLabNotes {
                id: "0123456789abcdef".into(),
                challenge: "c1".into(),
                text: "private note text".into(),
            }
        ),
        format!(
            "{:?}",
            crate::WorkspaceCommand::SavePack {
                draft: Box::new(draft()),
                dest: "/x/y.aemulab".into(),
            }
        ),
    ];
    for t in &texts {
        for secret in [
            "typed-secret",
            "private note",
            "9f3b2c71",
            "hardcoded-0c1d2e",
            "Challenge c1",
            "Find it",
            "one",
        ] {
            assert!(!t.contains(secret), "{secret} in {t}");
        }
    }
}

#[test]
fn assessment_report_includes_lab_progress() {
    let mut view = LabView::new(pack());
    view.submit(
        "c1",
        "FLAG{first-long-random}",
        time::macros::datetime!(2026-12-21 14:05 UTC),
    )
    .unwrap();
    view.reveal_hint("c2").unwrap();
    view.set_notes("c2", "notes stay in the write-up").unwrap();
    let mut input = crate::ReportInput {
        workspace: "W".into(),
        range: None,
        saved: time::macros::datetime!(2026-12-21 15:00 UTC),
        devices: vec![],
        apps: vec![],
        analysed: vec![],
        items: vec![],
        suppressions: vec![],
        notes: String::new(),
        app_version: "1.5.0".into(),
        lab: None,
    };
    assert!(!crate::assessment_report(&input, &[]).contains("## Lab"));
    input.lab = Some(Box::new(view));
    let md = crate::assessment_report(&input, &[]);
    let lab = &md[md.find("## Lab").unwrap()..];
    assert!(lab.contains("Solved 1 of 2"), "{lab}");
    assert!(lab.contains("Challenge c1"));
    // The solved time at this computer's offset, 24-hour.
    let solved = crate::assessment::stamp(crate::local_time(
        time::macros::datetime!(2026-12-21 14:05 UTC),
    ));
    assert!(lab.contains(&solved), "{lab}");
    assert!(lab.contains("hints used 1 of 3"), "{lab}");
    assert!(!md.contains("notes stay in the write-up"));
    assert!(!md.contains("first-long-random"));
    // A secret-looking lab title is listed in the preview, left out unless ticked.
    let mut secret = input.clone();
    if let Some(l) = secret.lab.as_mut() {
        l.pack.title = format!("Lab {AWS}");
    }
    let p = crate::report_preview(&secret);
    assert_eq!(p.secret_looking.len(), 1);
    assert!(!crate::assessment_report(&secret, &[]).contains(AWS));
    assert!(crate::assessment_report(&secret, &[p.secret_looking[0].0]).contains(AWS));
    // D10.3's order: the lab follows Suppressed and comes before the notes,
    // and a ticked number names the same piece in the preview and the report.
    let md = crate::assessment_report(&input, &[]);
    let (suppressed, lab, notes) = (
        md.find("## Suppressed").unwrap(),
        md.find("## Lab").unwrap(),
        md.find("## Notes").unwrap(),
    );
    assert!(suppressed < lab && lab < notes, "{md}");
    let other = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB"; // secret-scan:allow (a fake token)
    secret.notes = format!("token {other}");
    let p = crate::report_preview(&secret);
    assert_eq!(p.secret_looking.len(), 2);
    let notes_piece = p
        .labels
        .iter()
        .position(|l| l == "Your notes")
        .map(|i| p.secret_looking[i].0)
        .unwrap();
    let md = crate::assessment_report(&secret, &[notes_piece]);
    assert!(md.contains(other) && !md.contains(AWS), "{md}");
}

/// Seeded random bytes, mutations and truncations of a pack and of a
/// `lab.json` never panic: each is read within its rules or refused.
#[test]
fn pack_mutations_never_panic() {
    let base = pack_json(&[challenge("c1", "FLAG{a}"), challenge("c2", "FLAG{b}")]).into_bytes();
    let mut view = LabView::new(parse_pack(&base).unwrap());
    view.submit(
        "c1",
        "FLAG{a}",
        time::macros::datetime!(2026-12-21 14:05 UTC),
    )
    .unwrap();
    view.set_notes("c2", "n").unwrap();
    let lab = view.to_json().unwrap();
    let mut seed: u64 = 0x1ab5_eed5;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut accepted = 0;
    for round in 0..600 {
        let src = if round % 2 == 0 { &base } else { &lab };
        let mut bytes = src.clone();
        for _ in 0..(1 + next() % 6) {
            let at = (next() as usize) % (bytes.len() + 1);
            match next() % 4 {
                0 => bytes.insert(at, next() as u8),
                1 if at < bytes.len() => {
                    bytes.remove(at);
                }
                2 if at < bytes.len() => {
                    bytes[at] = b"{}[]\":,0123456789aflg"[(next() % 21) as usize]
                }
                _ if at < bytes.len() => bytes[at] = next() as u8,
                _ => {}
            }
        }
        if round % 7 == 0 {
            bytes.truncate((next() as usize) % (bytes.len() + 1));
        }
        if round % 50 == 0 {
            bytes = (0..(next() % 4096)).map(|_| next() as u8).collect();
        }
        if round % 2 == 0 {
            if let Ok(p) = parse_pack(&bytes) {
                accepted += 1;
                let _ = check_flag(&p, "c1", "FLAG{a}");
                let _ = write_up(&p, &LabView::new(p.clone()).progress);
            }
        } else if let Ok(v) = LabView::from_json(&bytes) {
            accepted += 1;
            let _ = write_up_with(&v, &[]);
            // What was read writes and reads back as itself.
            assert_eq!(LabView::from_json(&v.to_json().unwrap()).unwrap(), v);
        }
    }
    assert!(accepted > 0, "some mutations stay valid");
    // Deep nesting is refused, not a stack overflow.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(parse_pack(deep.as_bytes()).is_err());
    assert!(LabView::from_json(deep.as_bytes()).is_err());
}

/// Fix round 1: a lab file's JSON is never built as one untyped tree.
/// Here `progress` holds 32 MiB of entries: the list stops at
/// `MAX_CHALLENGES` (an error, before the rest is read into anything).
#[test]
fn huge_lab_json_progress_refused_at_the_cap() {
    let pack = pack_json(&[challenge("c1", "FLAG{a}")]);
    let entry = r#"{"id":"c1"},"#;
    let n = (MAX_LAB_FILE_BYTES as usize - pack.len() - 64) / entry.len();
    let mut json = format!(r#"{{"version":1,"pack":{pack},"progress":["#);
    json.push_str(&entry.repeat(n));
    json.push_str(r#"{"id":"c1"}]}"#);
    assert!(json.len() as u64 <= MAX_LAB_FILE_BYTES);
    assert!(json.len() > 31 << 20);
    let e = LabView::from_json(json.as_bytes()).unwrap_err();
    assert!(matches!(e, LabError::Invalid(_)), "{e:?}");
    // 32 MiB of deep junk under an unknown key: refused by the depth
    // limit, never a stack overflow.
    let deep = format!(
        r#"{{"version":1,"junk":{}{},"pack":{pack}}}"#,
        "[".repeat(16 << 20),
        "]".repeat(16 << 20)
    );
    assert!(LabView::from_json(deep.as_bytes()).is_err());
}

/// Wide junk under unknown keys is skipped as it is read (no tree is
/// kept): the lab reads as itself.
#[test]
fn wide_junk_under_unknown_keys_skipped() {
    let pack = pack_json(&[challenge("c1", "FLAG{a}")]);
    let junk = "0,".repeat(7 << 20);
    let json = format!(
        r#"{{"version":1,"junk":[{junk}0],"pack":{pack},"progress":[{{"id":"c1","attempts":2,"extra":[{junk}0]}}]}}"#
    );
    assert!(json.len() as u64 <= MAX_LAB_FILE_BYTES);
    let view = LabView::from_json(json.as_bytes()).unwrap();
    assert_eq!(view.progress.challenges[0].attempts, 2);
}

/// The pack inside `lab.json` is held to the pack's own 1 MiB cap.
#[test]
fn embedded_pack_over_1_mib_refused() {
    let pack = pack_json(&[challenge("c1", "FLAG{a}")]).replace(
        r#""author":"a""#,
        &format!(r#""author":"a","pad":"{}""#, "x".repeat(MAX_PACK_BYTES)),
    );
    let json = format!(r#"{{"version":1,"pack":{pack},"progress":[]}}"#);
    assert!(matches!(
        LabView::from_json(json.as_bytes()),
        Err(LabError::TooLarge(_))
    ));
}

/// A key named `flag` is refused in a lab file at any depth, in any case
/// and however its name is escaped; a value "flag" is not a key.
#[test]
fn flag_key_refused_at_depth_in_lab_json() {
    let pack = pack_json(&[challenge("c1", "FLAG{a}")]);
    let ok = format!(
        r#"{{"version":1,"pack":{pack},"progress":[{{"id":"c1","notes":"the \"flag\": was here"}}]}}"#
    );
    assert!(LabView::from_json(ok.as_bytes()).is_ok());
    // `\u0066lag` is `flag` escaped (final review item 22).
    for key in [r#""flag""#, r#""FLAG""#, r#""\u0066lag""#, "\"Flag\" "] {
        let bad = format!(
            r#"{{"version":1,"pack":{pack},"x":{{"a":[{{"b":{{{key}:"FLAG{{x}}"}}}}]}},"progress":[]}}"#
        );
        assert!(
            matches!(
                LabView::from_json(bad.as_bytes()),
                Err(LabError::PlaintextFlag)
            ),
            "{key}"
        );
        let in_progress =
            format!(r#"{{"version":1,"pack":{pack},"progress":[{{"id":"c1",{key}:"x"}}]}}"#);
        assert!(matches!(
            LabView::from_json(in_progress.as_bytes()),
            Err(LabError::PlaintextFlag)
        ));
        let in_pack = pack.replacen(r#""id":"c1","#, &format!(r#""id":"c1",{key}:1,"#), 1);
        assert!(matches!(
            parse_pack(in_pack.as_bytes()),
            Err(LabError::PlaintextFlag)
        ));
    }
}

/// Progress carries over a reload only under the same salt.
#[test]
fn reload_keeps_progress_only_under_the_same_salt() {
    let mut view = LabView::new(pack());
    view.submit(
        "c1",
        "FLAG{first-long-random}",
        time::macros::datetime!(2026-12-21 14:05 UTC),
    )
    .unwrap();
    let same = view.with_new_pack(pack());
    assert!(same.progress.challenges[0].solved_at.is_some());
    let mut other = pack();
    other.salt = "ffeeddccbbaa99887766554433221100".into();
    let reset = view.with_new_pack(other);
    assert!(reset.progress.challenges[0].solved_at.is_none());
}
