//! SPAPI-40 Task 6: rendered SQL per dialect. PostgreSQL and MySQL cannot run offline, so their
//! single-flight rotation statements are pinned as text here and exercised by the `#[ignore]`d
//! tests in `sql_live_databases.rs` when `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL`
//! are set.

use sp_jwt_rust::{Dialect, SqlTokenStore};

const REFRESH_SELECT: &str = "SELECT id, access_token_id, user_type, user_id, session_id, secret_hash, hash_key_id, scopes, claims, replaced_by_id, revoked_at, expires_at, created_at FROM sp_jwt_refresh_tokens WHERE id = ";

fn all() -> [(Dialect, sp_jwt_rust::store::sql::RotateSql); 3] {
    [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite]
        .map(|d| (d, SqlTokenStore::render_rotate_sql(d)))
}

#[test]
fn postgres_rotate_sql_has_for_update_and_conditional_update() {
    let sql = SqlTokenStore::render_rotate_sql(Dialect::Postgres);
    assert_eq!(
        sql.lock.as_deref(),
        Some(format!("{REFRESH_SELECT}$1 FOR UPDATE").as_str())
    );
    assert_eq!(
        sql.consume_old,
        "UPDATE sp_jwt_refresh_tokens SET revoked_at = $1, replaced_by_id = $2, updated_at = $3 WHERE id = $4 AND revoked_at IS NULL"
    );
    assert_eq!(
        sql.revoke_old_access,
        "UPDATE sp_jwt_access_tokens SET revoked_at = $1, updated_at = $2 WHERE id = (SELECT access_token_id FROM sp_jwt_refresh_tokens WHERE id = $3) AND revoked_at IS NULL"
    );
    assert_eq!(sql.select_old, format!("{REFRESH_SELECT}$1"));
    assert!(sql.insert_access.ends_with("VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)"));
    assert!(
        sql.insert_refresh
            .ends_with("VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)")
    );
}

#[test]
fn mysql_rotate_sql_has_for_update_and_conditional_update() {
    let sql = SqlTokenStore::render_rotate_sql(Dialect::Mysql);
    assert_eq!(
        sql.lock.as_deref(),
        Some(format!("{REFRESH_SELECT}? FOR UPDATE").as_str())
    );
    assert_eq!(
        sql.consume_old,
        "UPDATE sp_jwt_refresh_tokens SET revoked_at = ?, replaced_by_id = ?, updated_at = ? WHERE id = ? AND revoked_at IS NULL"
    );
    assert_eq!(
        sql.revoke_old_access,
        "UPDATE sp_jwt_access_tokens SET revoked_at = ?, updated_at = ? WHERE id = (SELECT access_token_id FROM sp_jwt_refresh_tokens WHERE id = ?) AND revoked_at IS NULL"
    );
    assert_eq!(sql.select_old, format!("{REFRESH_SELECT}?"));
}

#[test]
fn sqlite_rotate_sql_has_no_for_update_and_takes_the_write_lock_with_its_first_statement() {
    let sql = SqlTokenStore::render_rotate_sql(Dialect::Sqlite);
    // no row lock exists on SQLite; the transaction's first statement is the insert of the new
    // access row (a write), so the write lock is taken before anything is read
    assert_eq!(sql.lock, None);
    assert!(
        sql.insert_access
            .starts_with("INSERT INTO sp_jwt_access_tokens")
    );
    assert!(sql.consume_old.contains("AND revoked_at IS NULL"));
    for statement in [
        &sql.insert_access,
        &sql.insert_refresh,
        &sql.consume_old,
        &sql.revoke_old_access,
        &sql.select_old,
    ] {
        assert!(!statement.contains("FOR UPDATE"));
    }
}

#[test]
fn every_statement_uses_placeholders_only_and_the_counts_match_the_binds() {
    for (dialect, sql) in all() {
        let mut statements = vec![
            &sql.insert_access,
            &sql.insert_refresh,
            &sql.consume_old,
            &sql.revoke_old_access,
            &sql.select_old,
        ];
        if let Some(lock) = &sql.lock {
            statements.push(lock);
        }
        for statement in statements {
            // no literal value of any kind is spliced in: no quote, no digit outside `$n`
            assert!(!statement.contains('\''), "{dialect:?}: {statement}");
            assert!(!statement.contains('"'), "{dialect:?}: {statement}");
            let without_placeholders = if dialect == Dialect::Postgres {
                let mut text = String::new();
                let mut chars = statement.chars().peekable();
                while let Some(c) = chars.next() {
                    if c == '$' {
                        while chars.peek().is_some_and(char::is_ascii_digit) {
                            chars.next();
                        }
                    } else {
                        text.push(c);
                    }
                }
                text
            } else {
                statement.clone()
            };
            assert!(
                !without_placeholders.chars().any(|c| c.is_ascii_digit()),
                "{dialect:?}: {statement}"
            );
        }
        let marks = |s: &str| {
            if dialect == Dialect::Postgres {
                s.matches('$').count()
            } else {
                s.matches('?').count()
            }
        };
        let columns = |s: &str| {
            s.split('(')
                .nth(1)
                .map_or(0, |c| c.split(')').next().unwrap_or("").split(',').count())
        };
        assert_eq!(marks(&sql.insert_access), 20);
        assert_eq!(columns(&sql.insert_access), 20);
        assert_eq!(marks(&sql.insert_refresh), 14);
        assert_eq!(columns(&sql.insert_refresh), 14);
        assert_eq!(marks(&sql.consume_old), 4);
        assert_eq!(marks(&sql.revoke_old_access), 3);
        assert_eq!(marks(&sql.select_old), 1);
    }
}

#[test]
fn mariadb_uses_the_mysql_dialect_and_placeholders_are_positional_only_on_postgres() {
    use laravel::db::Driver;
    assert_eq!(Dialect::from_driver(Driver::MariaDb), Dialect::Mysql);
    assert_eq!(Dialect::from_driver(Driver::MySql), Dialect::Mysql);
    assert_eq!(Dialect::from_driver(Driver::Postgres), Dialect::Postgres);
    assert_eq!(Dialect::from_driver(Driver::Sqlite), Dialect::Sqlite);
}
