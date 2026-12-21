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
/// Temp's schema table, under both its names: ALTER TABLE rewrites it.
const TEMP_SCHEMA_TABLES: &[&str] = &["sqlite_temp_master", "sqlite_temp_schema"];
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
    let is_temp = ctx
        .database_name
        .is_some_and(|d| d.eq_ignore_ascii_case("temp"));
    match ctx.action {
        AuthAction::Select | AuthAction::Recursive => None,
        // ALTER TABLE reads temp's schema table and rewrites it too (temp
        // is always empty: nothing can be created in it). Main and temp
        // are the only databases there are (no ATTACH).
        AuthAction::Read { .. } => on_main(main_or_none || is_temp),
        AuthAction::Update { table_name, .. } if is_temp => on_main(
            TEMP_SCHEMA_TABLES
                .iter()
                .any(|t| t.eq_ignore_ascii_case(table_name)),
        ),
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
        // The action names the database; the context's third argument is
        // empty or, for DROP COLUMN, the column's name.
        AuthAction::AlterTable { database_name, .. } => on_main(is_main(Some(database_name))),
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
/// whitespace, empty statements (`;`, which SQLite skips) and `--` and
/// `/* */` comments; `None` when there is no word (or a comment never ends).
pub fn leading_keyword(sql: &str) -> Option<String> {
    let mut rest = sql;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ';');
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
    use crate::{
        CELL_FILE_CAP, Cell, Database, EDIT_SQL_LENGTH, EDIT_VDBE_OP, Fail, OpenMode,
        QUERY_TIMEOUT, SCHEMA_TOO_LONG, SUPER_JOURNAL, SUPER_JOURNAL_MAGIC, SqlError,
    };
    use rusqlite::limits::Limit;
    use std::path::{Path, PathBuf};

    /// Runs user SQL as the SQL box does ([`Database::execute`]; in read
    /// mode that is `query`), answering with its rows (none for a change).
    fn exec(db: &Database, sql: &str) -> Result<crate::QueryResult, SqlError> {
        db.execute(sql, Path::new("")).map(|outcome| match outcome {
            crate::SqlOutcome::Rows(rows) => rows,
            crate::SqlOutcome::Changed(_) => crate::QueryResult::default(),
        })
    }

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
        exec(&db, "UPDATE t SET a = 2").unwrap();
        assert_eq!(db.conn.changes(), 1);
        assert_eq!(
            exec(&db, "SELECT a FROM t").unwrap().rows,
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
        exec(&db, "INSERT INTO t VALUES (1)").unwrap();
        assert_eq!(
            exec(&db, "SELECT count(*) FROM log").unwrap().rows,
            vec![vec![Cell::Int(1)]]
        );
        assert_eq!(
            exec(&db, "SELECT count(*) FROM t").unwrap().rows,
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
            let r = exec(&db, &sql);
            assert!(
                matches!(&r, Err(SqlError::Denied(m)) if !m.is_empty()),
                "{sql}: {r:?}"
            );
        }
        assert!(!into.exists());
        assert!(!dir.path().join("x").exists());
        // The connection still works and nothing changed.
        assert_eq!(
            exec(&db, "SELECT count(*) FROM t").unwrap().rows,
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
            exec(&db, "PRAGMA journal_mode=OFF"),
            Err(SqlError::Denied(DENY_PRAGMA.into()))
        );
        assert_eq!(
            exec(&db, "CREATE TEMP TABLE x(a)"),
            Err(SqlError::Denied(DENY_TEMP.into()))
        );
        // A later refusal doesn't carry an earlier reason.
        let r = exec(&db, "SELECT load_extension('x')");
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
            assert_eq!(
                exec(&db, sql),
                Err(SqlError::Denied(reason.into())),
                "{sql}"
            );
        }
        assert_eq!(gate("SELECT 1"), Ok(()));
        assert!(!dir.path().join("y.db").exists());
    }

    #[test]
    fn pragma_read_list_and_user_version_are_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a, b);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let info = exec(&db, "PRAGMA table_info(t)").unwrap();
        assert_eq!(info.rows.len(), 2);
        exec(&db, "PRAGMA user_version = 7").unwrap();
        assert_eq!(
            exec(&db, "PRAGMA user_version").unwrap().rows,
            vec![vec![Cell::Int(7)]]
        );
        exec(&db, "PRAGMA application_id = 9").unwrap();
        assert_eq!(pragma_int(&db, "application_id"), 9);
        assert!(exec(&db, "PRAGMA index_list(t)").is_ok());
        assert!(exec(&db, "PRAGMA foreign_key_list(t)").is_ok());
        // Every other pragma, even one that only reads, is refused.
        assert!(matches!(
            exec(&db, "PRAGMA temp.user_version = 1"),
            Err(SqlError::Denied(_))
        ));
        assert!(matches!(
            exec(&db, "PRAGMA foreign_keys = ON"),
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
            let r = exec(&db, sql);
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
        let r = exec(&db, &format!("SELECT zeroblob({})", (64 << 20) + 1));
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

    /// Names in `sqlite_master` of `kind`, sorted.
    fn master(db: &Database, kind: &str) -> Vec<String> {
        db.run(false, |c| {
            let mut stmt =
                c.prepare("SELECT name FROM main.sqlite_master WHERE type = ?1 ORDER BY name")?;
            let rows = stmt.query_map([kind], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap()
    }

    fn columns(db: &Database, table: &str) -> Vec<String> {
        exec(db, &format!("PRAGMA table_info({table})"))
            .unwrap()
            .rows
            .into_iter()
            .map(|r| match &r[1] {
                Cell::Text(t) => t.clone(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn alter_fixture(dir: &Path) -> Database {
        let path = fixture(
            dir,
            "CREATE TABLE o(a, b); INSERT INTO o VALUES (1, 2);
             CREATE INDEX o_a ON o(a);
             CREATE VIEW ov AS SELECT a FROM o;
             CREATE TRIGGER ot AFTER INSERT ON o BEGIN SELECT new.a; END;",
        );
        Database::open_edit(&path, QUERY_TIMEOUT).unwrap()
    }

    #[test]
    fn alter_rename_table_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let db = alter_fixture(dir.path());
        let r = exec(&db, "ALTER TABLE o RENAME TO o2");
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(master(&db, "table"), vec!["o2"]);
        assert_eq!(
            exec(&db, "SELECT a FROM o2").unwrap().rows,
            vec![vec![Cell::Int(1)]]
        );
        assert_eq!(
            exec(&db, "SELECT a FROM ov").unwrap().rows,
            vec![vec![Cell::Int(1)]],
            "the view follows the rename"
        );
    }

    #[test]
    fn alter_rename_column_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let db = alter_fixture(dir.path());
        let r = exec(&db, "ALTER TABLE o RENAME COLUMN a TO c");
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(columns(&db, "o"), vec!["c", "b"]);
        assert_eq!(master(&db, "index"), vec!["o_a"]);
    }

    #[test]
    fn alter_drop_column_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let db = alter_fixture(dir.path());
        let r = exec(&db, "ALTER TABLE o DROP COLUMN b");
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(columns(&db, "o"), vec!["a"]);
    }

    #[test]
    fn alter_add_column_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let db = alter_fixture(dir.path());
        let r = exec(&db, "ALTER TABLE o ADD COLUMN z TEXT DEFAULT 'q'");
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(columns(&db, "o"), vec!["a", "b", "z"]);
    }

    #[test]
    fn temp_stays_closed_while_alter_works() {
        let dir = tempfile::tempdir().unwrap();
        let db = alter_fixture(dir.path());
        for sql in [
            "CREATE TEMP TABLE x(a)",
            "CREATE TEMP VIEW x AS SELECT 1",
            "CREATE TEMP TRIGGER x AFTER INSERT ON o BEGIN SELECT 1; END",
            "CREATE TABLE temp.x(a)",
        ] {
            let r = exec(&db, sql);
            assert!(matches!(r, Err(SqlError::Denied(_))), "{sql}: {r:?}");
        }
        // The schema table itself: refused (by the authorizer or by
        // defensive mode), so temp stays empty.
        for sql in [
            "INSERT INTO temp.sqlite_master VALUES ('table', 'x', 'x', 0, 'CREATE TABLE x(a)')",
            "UPDATE temp.sqlite_master SET sql = 'x'",
            "DELETE FROM temp.sqlite_master",
        ] {
            let r = exec(&db, sql);
            assert!(r.is_err(), "{sql}: {r:?}");
        }
        exec(&db, "ALTER TABLE o RENAME TO o2").unwrap();
        assert_eq!(
            exec(&db, "SELECT count(*) FROM temp.sqlite_master")
                .unwrap()
                .rows,
            vec![vec![Cell::Int(0)]]
        );
    }

    #[test]
    fn schema_change_with_long_object_sql_keeps_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            &format!(
                "CREATE TABLE o(a); CREATE TABLE log(x); INSERT INTO o VALUES (1);
                 CREATE TRIGGER big AFTER INSERT ON o BEGIN INSERT INTO log VALUES ('{}'); END;",
                "y".repeat(20_000)
            ),
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert_eq!(
            db.conn.limit(Limit::SQLITE_LIMIT_SQL_LENGTH).unwrap(),
            EDIT_SQL_LENGTH
        );
        let r = exec(&db, "ALTER TABLE o ADD COLUMN z");
        assert!(r.is_ok(), "{r:?}");
        exec(&db, "INSERT INTO o VALUES (2, 3)").unwrap();
        assert_eq!(
            exec(&db, "SELECT count(*) FROM log").unwrap().rows,
            vec![vec![Cell::Int(1)]]
        );
        assert!(db.schema(false).is_ok());
        // User SQL is still capped before it reaches SQLite.
        let long = format!("SELECT '{}'", "x".repeat(crate::MAX_SQL_LEN));
        assert_eq!(exec(&db, &long), Err(SqlError::TooLong));
        // Read mode keeps its own limit.
        let ro = Database::open(&path).unwrap();
        assert_eq!(
            ro.conn.limit(Limit::SQLITE_LIMIT_SQL_LENGTH).unwrap(),
            crate::MAX_SQL_LEN as i32
        );
    }

    /// Android made the schema under SQLite's compiled limits; a schema
    /// change makes SQLite parse all of it again, so the edit mode must
    /// accept what those limits accept.
    #[test]
    fn schema_with_deep_expression_survives_schema_change() {
        let dir = tempfile::tempdir().unwrap();
        let deep = format!("{}1{}", "1+(".repeat(150), ")".repeat(150));
        let wide: Vec<String> = (0..1_100).map(|i| format!("c{i}")).collect();
        let compound: Vec<String> = (0..150).map(|i| format!("SELECT {i}")).collect();
        let path = fixture(
            dir.path(),
            &format!(
                "CREATE TABLE o(a); INSERT INTO o VALUES (1);
                 CREATE VIEW deep AS SELECT {deep} AS x;
                 CREATE TABLE wide({});
                 CREATE VIEW many AS {};
                 CREATE TRIGGER deep_tr AFTER INSERT ON o BEGIN SELECT {deep}; END;",
                wide.join(", "),
                compound.join(" UNION ALL ")
            ),
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let defaults = rusqlite::Connection::open_in_memory().unwrap();
        for limit in [
            Limit::SQLITE_LIMIT_EXPR_DEPTH,
            Limit::SQLITE_LIMIT_COLUMN,
            Limit::SQLITE_LIMIT_FUNCTION_ARG,
            Limit::SQLITE_LIMIT_COMPOUND_SELECT,
        ] {
            assert_eq!(
                db.conn.limit(limit).unwrap(),
                defaults.limit(limit).unwrap(),
                "{limit:?}"
            );
        }
        let r = exec(&db, "ALTER TABLE o ADD COLUMN z");
        assert!(r.is_ok(), "{r:?}");
        let r = exec(&db, "INSERT INTO o VALUES (2, 3)");
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(
            exec(&db, "SELECT x FROM deep").unwrap().rows,
            vec![vec![Cell::Int(151)]]
        );
        assert_eq!(
            exec(&db, "SELECT count(*) FROM many").unwrap().rows,
            vec![vec![Cell::Int(150)]]
        );
        assert_eq!(
            exec(&db, "SELECT count(*) FROM o").unwrap().rows,
            vec![vec![Cell::Int(2)]]
        );
        assert!(db.schema(false).is_ok());
        assert_eq!(db.structure("wide").unwrap().columns.len(), 1_000);
        // User SQL keeps the text cap.
        let long = format!("SELECT '{}'", "x".repeat(crate::MAX_SQL_LEN));
        assert_eq!(exec(&db, &long), Err(SqlError::TooLong));
    }

    /// A chain of views, each reading the one below twice, compiles to a
    /// program that doubles with every level; preparing can't be stopped by
    /// the time limit, so the program size cap ends it.
    ///
    /// Building it fills SQLite's heap up to the process-wide limit (the
    /// heap limit ends it before the program cap is reached), which would
    /// make other tests' allocations fail at random, so it runs in a child
    /// process of its own.
    #[test]
    fn compile_bomb_stops_at_edit_program_cap() {
        crate::tests::in_own_process(
            "authz::tests::compile_bomb_stops_at_edit_program_cap",
            compile_bomb_body,
        );
    }

    fn compile_bomb_body() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a); INSERT INTO t VALUES (1);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert_eq!(
            db.conn.limit(Limit::SQLITE_LIMIT_VDBE_OP).unwrap(),
            EDIT_VDBE_OP
        );
        let terms: Vec<String> = (0..400).map(|i| format!("a*{i}")).collect();
        exec(
            &db,
            &format!("CREATE VIEW v0 AS SELECT {} AS a FROM t", terms.join("+")),
        )
        .unwrap();
        for level in 1..=15 {
            let below = level - 1;
            exec(&db, &format!(
                "CREATE VIEW v{level} AS SELECT a FROM v{below} UNION ALL SELECT a FROM v{below}"
            ))
            .unwrap();
        }
        let start = std::time::Instant::now();
        let r = exec(&db, "SELECT count(*) FROM v15");
        assert!(r.is_err(), "{r:?}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        // The connection still works afterwards.
        assert_eq!(
            exec(&db, "SELECT count(*) FROM v2").unwrap().rows,
            vec![vec![Cell::Int(4)]]
        );
    }

    #[test]
    fn schema_sql_longer_than_the_edit_limit_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            &format!(
                "CREATE TABLE o(a); CREATE TABLE log(x);
                 CREATE TRIGGER big AFTER INSERT ON o BEGIN INSERT INTO log VALUES ('{}'); END;",
                "y".repeat(EDIT_SQL_LENGTH as usize)
            ),
        );
        assert_eq!(
            Database::open_edit(&path, QUERY_TIMEOUT).err(),
            Some(SqlError::Open(SCHEMA_TOO_LONG.into()))
        );
        assert!(Database::open(&path).is_ok(), "browsing still works");
    }

    #[test]
    fn read_mode_no_such_function_message_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a);");
        let db = Database::open(&path).unwrap();
        assert_eq!(
            exec(&db, "SELECT foo(1)"),
            Err(SqlError::Syntax("no such function: foo".into()))
        );
        assert_eq!(
            exec(&db, "SELECT _TOKENIZE('a', 1, 'b', ' ')"),
            Err(SqlError::Syntax("no such function: _TOKENIZE".into()))
        );
    }

    #[test]
    fn typo_function_in_edit_says_no_such_function() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert_eq!(
            exec(&db, "SELECT uper('a')"),
            Err(SqlError::Syntax("no such function: uper".into()))
        );
        assert_eq!(
            exec(&db, "SELECT readfile('/etc/passwd')"),
            Err(SqlError::Syntax("no such function: readfile".into()))
        );
        // A function only Android has gets the Android-only message.
        assert_eq!(
            exec(&db, "SELECT phone_numbers_equal('1', '2')"),
            Err(SqlError::Other(crate::android_only_query(
                "phone_numbers_equal"
            )))
        );
    }

    #[test]
    fn journal_naming_a_super_journal_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a); INSERT INTO t VALUES (1);");
        let mut journal = vec![0u8; 512];
        journal.extend_from_slice(b"x-mj12345A9BC");
        journal.extend_from_slice(&13u32.to_be_bytes());
        journal.extend_from_slice(&0u32.to_be_bytes());
        journal.extend_from_slice(&SUPER_JOURNAL_MAGIC);
        let journal_path = dir.path().join("app.db-journal");
        std::fs::write(&journal_path, &journal).unwrap();
        assert_eq!(
            Database::open_edit(&path, QUERY_TIMEOUT).err(),
            Some(SqlError::Open(SUPER_JOURNAL.into()))
        );
        assert!(journal_path.exists(), "the journal is left alone");
        // A journal that doesn't end with the magic is no reason to refuse.
        std::fs::write(&journal_path, vec![0u8; 512]).unwrap();
        assert!(Database::open_edit(&path, QUERY_TIMEOUT).is_ok());
    }

    #[test]
    fn the_gate_skips_leading_semicolons() {
        assert_eq!(leading_keyword(";VACUUM"), Some("VACUUM".into()));
        assert_eq!(
            leading_keyword("; ;\n;ATTACH 'x' AS y"),
            Some("ATTACH".into())
        );
        assert_eq!(leading_keyword("; -- c\n; BEGIN"), Some("BEGIN".into()));
        assert_eq!(leading_keyword(";;"), None);
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a);");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        for (sql, reason) in [
            (";VACUUM", DENY_VACUUM),
            ("; ;ATTACH 'y' AS y", DENY_ATTACH),
            (";BEGIN", DENY_TRANSACTION),
        ] {
            assert_eq!(
                exec(&db, sql),
                Err(SqlError::Denied(reason.into())),
                "{sql}"
            );
        }
    }
}
