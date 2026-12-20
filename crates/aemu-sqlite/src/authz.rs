//! The edit mode's write authorizer and keyword gate (plan decision 2).
//!
//! The read rules, plus writes and schema changes on `main` only. Pragmas
//! are a read list plus `user_version` and `application_id`. Attaching,
//! transactions, savepoints, the temp database, virtual tables and the unsafe
//! functions are refused with a reason. The authorizer doesn't see every
//! statement (VACUUM, a transaction's end), so [`gate`] refuses those by
//! their first keyword before anything is prepared.

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use crate::{SqlError, UNSAFE_FUNCTIONS};

pub(crate) const DENY_ATTACH: &str = "Other databases can't be attached or detached.";
pub(crate) const DENY_TRANSACTION: &str =
    "Each statement runs on its own; transactions and savepoints aren't allowed.";
pub(crate) const DENY_TEMP: &str = "The temp database isn't available while editing.";
pub(crate) const DENY_VTAB: &str = "Virtual tables can't be created or dropped here.";
pub(crate) const DENY_PRAGMA: &str =
    "Only the pragmas that read a table's structure, user_version and application_id are allowed.";
pub(crate) const DENY_FUNCTION: &str = "This function isn't allowed.";
pub(crate) const DENY_VACUUM: &str = "VACUUM isn't allowed on the edit copy.";
const DENY_OTHER: &str = "This isn't allowed while editing.";

/// Pragmas that only read, allowed with or without an argument.
const READ_PRAGMAS: &[&str] = &[
    "table_info",
    "table_xinfo",
    "index_list",
    "index_info",
    "index_xinfo",
    "foreign_key_list",
    "data_version",
];
/// Header values a statement may read or set.
const VALUE_PRAGMAS: &[&str] = &["user_version", "application_id"];
/// Characters of a leading keyword kept.
const MAX_KEYWORD: usize = 16;

/// The write authorizer's decision for user SQL in edit mode.
pub(crate) fn authorize_edit(ctx: &AuthContext<'_>) -> Authorization {
    match edit_refusal(ctx) {
        None => Authorization::Allow,
        Some(_) => Authorization::Deny,
    }
}

/// Why [`authorize_edit`] refuses `ctx`, or `None` when it allows it.
pub(crate) fn edit_refusal(ctx: &AuthContext<'_>) -> Option<&'static str> {
    let is_main = |db: Option<&str>| db.is_some_and(|d| d.eq_ignore_ascii_case("main"));
    // Reads, pragmas and functions may name no database; writes always do.
    let main_or_none = ctx.database_name.is_none() || is_main(ctx.database_name);
    let on_main = |ok: bool| if ok { None } else { Some(DENY_TEMP) };
    match ctx.action {
        AuthAction::Select | AuthAction::Recursive => None,
        AuthAction::Read { .. } => on_main(main_or_none),
        AuthAction::Insert { .. }
        | AuthAction::Update { .. }
        | AuthAction::Delete { .. }
        | AuthAction::CreateTable { .. }
        | AuthAction::CreateIndex { .. }
        | AuthAction::CreateTrigger { .. }
        | AuthAction::CreateView { .. }
        | AuthAction::DropTable { .. }
        | AuthAction::DropIndex { .. }
        | AuthAction::DropTrigger { .. }
        | AuthAction::DropView { .. }
        | AuthAction::Reindex { .. }
        | AuthAction::Analyze { .. } => on_main(is_main(ctx.database_name)),
        AuthAction::AlterTable { database_name, .. } => {
            on_main(is_main(Some(database_name)) && main_or_none)
        }
        AuthAction::CreateTempIndex { .. }
        | AuthAction::CreateTempTable { .. }
        | AuthAction::CreateTempTrigger { .. }
        | AuthAction::CreateTempView { .. }
        | AuthAction::DropTempIndex { .. }
        | AuthAction::DropTempTable { .. }
        | AuthAction::DropTempTrigger { .. }
        | AuthAction::DropTempView { .. } => Some(DENY_TEMP),
        AuthAction::Attach { .. } | AuthAction::Detach { .. } => Some(DENY_ATTACH),
        AuthAction::Transaction { .. } | AuthAction::Savepoint { .. } => Some(DENY_TRANSACTION),
        AuthAction::CreateVtable { .. } | AuthAction::DropVtable { .. } => Some(DENY_VTAB),
        AuthAction::Pragma { pragma_name, .. } => {
            let listed = READ_PRAGMAS
                .iter()
                .chain(VALUE_PRAGMAS)
                .any(|p| p.eq_ignore_ascii_case(pragma_name));
            if !listed {
                Some(DENY_PRAGMA)
            } else {
                on_main(main_or_none)
            }
        }
        AuthAction::Function { function_name } => {
            if UNSAFE_FUNCTIONS
                .iter()
                .any(|f| f.eq_ignore_ascii_case(function_name))
            {
                Some(DENY_FUNCTION)
            } else {
                None
            }
        }
        _ => Some(DENY_OTHER),
    }
}

/// The keyword gate: refuses, before it is prepared, a statement the
/// authorizer can't see whole.
pub(crate) fn gate(sql: &str) -> Result<(), SqlError> {
    let reason = match leading_keyword(sql).as_deref() {
        Some("VACUUM") => DENY_VACUUM,
        Some("ATTACH" | "DETACH") => DENY_ATTACH,
        Some("BEGIN" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE") => DENY_TRANSACTION,
        _ => return Ok(()),
    };
    Err(SqlError::Denied(reason.into()))
}

/// The first word of `sql`, upper-cased and at most 16 characters, after
/// whitespace and `--` and `/* */` comments; `None` when there is no word
/// (or a comment never ends).
pub fn leading_keyword(sql: &str) -> Option<String> {
    let mut rest = sql;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if let Some(after) = rest.strip_prefix("--") {
            rest = &after[after.find('\n')? + 1..];
        } else if let Some(after) = rest.strip_prefix("/*") {
            rest = &after[after.find("*/")? + 2..];
        } else {
            break;
        }
    }
    let word: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphabetic() || *c == '_')
        .take(MAX_KEYWORD)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (!word.is_empty()).then_some(word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CELL_FILE_CAP, Cell, Database, Fail, OpenMode, QUERY_TIMEOUT, SqlError};
    use std::path::{Path, PathBuf};

    fn fixture(dir: &Path, sql: &str) -> PathBuf {
        let path = dir.join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        path
    }

    fn pragma_int(db: &Database, name: &str) -> i64 {
        db.run(false, |c| {
            c.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
                .map_err(Fail::from)
        })
        .unwrap()
    }

    #[test]
    fn edit_mode_writes_and_read_mode_still_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a INTEGER); INSERT INTO t VALUES (1);",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert_eq!(db.mode(), OpenMode::Edit);
        db.query("UPDATE t SET a = 2").unwrap();
        assert_eq!(db.conn.changes(), 1);
        assert_eq!(
            db.query("SELECT a FROM t").unwrap().rows,
            vec![vec![Cell::Int(2)]]
        );
        drop(db);
        let ro = Database::open(&path).unwrap();
        assert_eq!(ro.mode(), OpenMode::ReadOnly);
        let r = ro.query("UPDATE t SET a = 3");
        assert!(matches!(r, Err(SqlError::Denied(_))), "{r:?}");
        assert_eq!(
            ro.query("SELECT a FROM t").unwrap().rows,
            vec![vec![Cell::Int(2)]]
        );
    }

    #[test]
    fn edit_mode_runs_triggers_but_not_recursively() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a); CREATE TABLE log(x);
             CREATE TRIGGER tr AFTER INSERT ON t BEGIN
               INSERT INTO log VALUES (new.a);
               INSERT INTO t VALUES (new.a + 1);
             END;",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        db.query("INSERT INTO t VALUES (1)").unwrap();
        assert_eq!(
            db.query("SELECT count(*) FROM log").unwrap().rows,
            vec![vec![Cell::Int(1)]]
        );
        assert_eq!(
            db.query("SELECT count(*) FROM t").unwrap().rows,
            vec![vec![Cell::Int(2)]]
        );
        assert_eq!(pragma_int(&db, "recursive_triggers"), 0);
    }

    #[test]
    fn foreign_keys_follow_the_switch() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert_eq!(pragma_int(&db, "foreign_keys"), 0);
        db.set_foreign_keys(true).unwrap();
        assert_eq!(pragma_int(&db, "foreign_keys"), 1);
        db.set_foreign_keys(false).unwrap();
        assert_eq!(pragma_int(&db, "foreign_keys"), 0);
    }

    #[test]
    fn write_authorizer_refusals() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a); INSERT INTO t VALUES (1);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let into = dir.path().join("x.db");
        for sql in [
            "ATTACH 'x' AS y".to_string(),
            "DETACH y".to_string(),
            "VACUUM".to_string(),
            "VACUUM INTO '/tmp/x.db'".to_string(),
            format!("VACUUM INTO '{}'", into.display()),
            "BEGIN".to_string(),
            "SAVEPOINT s".to_string(),
            "PRAGMA writable_schema=ON".to_string(),
            "PRAGMA journal_mode=OFF".to_string(),
            "CREATE TEMP TABLE x(a)".to_string(),
            "CREATE VIRTUAL TABLE v USING fts5(a)".to_string(),
            "SELECT load_extension('x')".to_string(),
            "  -- a comment\n/* and one more */ vacuum".to_string(),
        ] {
            let r = db.query(&sql);
            assert!(
                matches!(&r, Err(SqlError::Denied(m)) if !m.is_empty()),
                "{sql}: {r:?}"
            );
        }
        assert!(!into.exists());
        assert!(!dir.path().join("x").exists());
        // The connection still works and nothing changed.
        assert_eq!(
            db.query("SELECT count(*) FROM t").unwrap().rows,
            vec![vec![Cell::Int(1)]]
        );
        assert_eq!(pragma_int(&db, "writable_schema"), 0);
    }

    #[test]
    fn edit_refusals_name_their_reason() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert_eq!(
            db.query("PRAGMA journal_mode=OFF"),
            Err(SqlError::Denied(DENY_PRAGMA.into()))
        );
        assert_eq!(
            db.query("CREATE TEMP TABLE x(a)"),
            Err(SqlError::Denied(DENY_TEMP.into()))
        );
        // A later refusal doesn't carry an earlier reason.
        let r = db.query("SELECT load_extension('x')");
        assert_eq!(r, Err(SqlError::Denied(DENY_FUNCTION.into())));
        // The keyword gate answers before anything is prepared.
        for (sql, reason) in [
            ("/* x */ VACUUM", DENY_VACUUM),
            ("vacuum into 'y.db'", DENY_VACUUM),
            ("ATTACH 'y' AS y", DENY_ATTACH),
            ("DETACH y", DENY_ATTACH),
            ("BEGIN", DENY_TRANSACTION),
            ("COMMIT", DENY_TRANSACTION),
            ("END", DENY_TRANSACTION),
            ("ROLLBACK", DENY_TRANSACTION),
            ("SAVEPOINT s", DENY_TRANSACTION),
            ("RELEASE s", DENY_TRANSACTION),
        ] {
            assert_eq!(gate(sql), Err(SqlError::Denied(reason.into())), "{sql}");
            assert_eq!(db.query(sql), Err(SqlError::Denied(reason.into())), "{sql}");
        }
        assert_eq!(gate("SELECT 1"), Ok(()));
        assert!(!dir.path().join("y.db").exists());
    }

    #[test]
    fn pragma_read_list_and_user_version_are_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a, b);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let info = db.query("PRAGMA table_info(t)").unwrap();
        assert_eq!(info.rows.len(), 2);
        db.query("PRAGMA user_version = 7").unwrap();
        assert_eq!(
            db.query("PRAGMA user_version").unwrap().rows,
            vec![vec![Cell::Int(7)]]
        );
        db.query("PRAGMA application_id = 9").unwrap();
        assert_eq!(pragma_int(&db, "application_id"), 9);
        assert!(db.query("PRAGMA index_list(t)").is_ok());
        assert!(db.query("PRAGMA foreign_key_list(t)").is_ok());
        // Every other pragma, even one that only reads, is refused.
        assert!(matches!(
            db.query("PRAGMA temp.user_version = 1"),
            Err(SqlError::Denied(_))
        ));
        assert!(matches!(
            db.query("PRAGMA foreign_keys = ON"),
            Err(SqlError::Denied(_))
        ));
    }

    #[test]
    fn edit_mode_allows_dml_and_ddl_on_main() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        for sql in [
            "INSERT INTO t VALUES (1)",
            "CREATE TABLE z(a, b)",
            "CREATE INDEX z_a ON z(a)",
            "CREATE VIEW zv AS SELECT a FROM z",
            "CREATE TRIGGER zt AFTER INSERT ON z BEGIN SELECT 1; END",
            "ALTER TABLE z ADD COLUMN c",
            "REINDEX",
            "ANALYZE",
            "DROP VIEW zv",
            "DROP TRIGGER zt",
            "DROP INDEX z_a",
            "DROP TABLE z",
            "DELETE FROM t",
        ] {
            let r = db.query(sql);
            assert!(r.is_ok(), "{sql}: {r:?}");
        }
    }

    #[test]
    fn leading_keyword_skips_comments() {
        assert_eq!(
            leading_keyword("  -- c\n/* x */ vacuum"),
            Some("VACUUM".to_string())
        );
        assert_eq!(leading_keyword(""), None);
        assert_eq!(leading_keyword("   \n\t"), None);
        assert_eq!(leading_keyword("/* never closed vacuum"), None);
        assert_eq!(leading_keyword("-- only a comment"), None);
        assert_eq!(leading_keyword("(SELECT 1)"), None);
        assert_eq!(leading_keyword("Begin;"), Some("BEGIN".to_string()));
        assert_eq!(
            leading_keyword(&"a".repeat(40)),
            Some("A".repeat(16)),
            "at most 16 characters"
        );
    }

    #[test]
    fn edit_mode_length_limit_is_64_mib() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let r = db
            .query(&format!("SELECT zeroblob({CELL_FILE_CAP})"))
            .unwrap();
        assert!(
            matches!(&r.rows[0][0], Cell::Blob { len, .. } if *len == 64 << 20),
            "{:?}",
            r.rows[0][0]
        );
        let r = db.query(&format!("SELECT zeroblob({})", (64 << 20) + 1));
        assert!(
            matches!(&r, Err(SqlError::Other(m)) if m.contains("too big to show")),
            "{r:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_journal_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a);");
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("other-journal");
        std::fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("app.db-journal")).unwrap();
        assert!(matches!(
            Database::open_edit(&path, QUERY_TIMEOUT),
            Err(SqlError::Open(_))
        ));
        assert!(matches!(Database::open(&path), Err(SqlError::Open(_))));
    }
}
