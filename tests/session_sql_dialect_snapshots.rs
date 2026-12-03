//! SPAPI-44 Task 5: the session SQL rendered per dialect. PostgreSQL and MySQL cannot run
//! offline, so their statements are pinned as text here and exercised by the `#[ignore]`d tests
//! in `session_sql_live_databases.rs` when `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL`
//! are set.

use sp_jwt_rust::store::sql::SessionSql;
use sp_jwt_rust::{Dialect, SqlTokenStore};

const LIST_PG: &str = "SELECT a.session_id, a.device_id, a.device_name, a.ip_address, a.user_agent, a.last_used_at, a.created_at FROM sp_jwt_refresh_tokens r JOIN sp_jwt_access_tokens a ON a.id = r.access_token_id AND a.user_type = r.user_type AND a.user_id = r.user_id WHERE r.user_type = $1 AND r.user_id = $2 AND r.revoked_at IS NULL AND r.expires_at > $3 AND NOT EXISTS (SELECT 1 FROM sp_jwt_refresh_tokens n WHERE n.session_id = r.session_id AND n.user_type = r.user_type AND n.user_id = r.user_id AND n.revoked_at IS NULL AND n.expires_at > $4 AND (n.created_at > r.created_at OR (n.created_at = r.created_at AND n.id > r.id))) ORDER BY CASE WHEN a.last_used_at IS NULL THEN 1 ELSE 0 END, a.last_used_at DESC, a.created_at DESC, a.session_id LIMIT $5";
const OWNED_LOCK_PG: &str = "SELECT id FROM sp_jwt_refresh_tokens WHERE session_id = $1 AND user_type = $2 AND user_id = $3 AND revoked_at IS NULL FOR UPDATE";
const OWNED_ACCESS_PG: &str = "UPDATE sp_jwt_access_tokens SET revoked_at = $1, updated_at = $2 WHERE session_id = $3 AND user_type = $4 AND user_id = $5 AND revoked_at IS NULL";
const OWNED_REFRESH_PG: &str = "UPDATE sp_jwt_refresh_tokens SET revoked_at = $1, updated_at = $2 WHERE session_id = $3 AND user_type = $4 AND user_id = $5 AND revoked_at IS NULL";
const DEVICE_LOCK_PG: &str = "SELECT id FROM sp_jwt_refresh_tokens WHERE user_type = $1 AND user_id = $2 AND revoked_at IS NULL AND session_id IN (SELECT session_id FROM (SELECT DISTINCT session_id FROM sp_jwt_access_tokens WHERE user_type = $3 AND user_id = $4 AND device_id = $5) d) AND session_id <> $6 FOR UPDATE";
const DEVICE_LIVE_PG: &str = "SELECT DISTINCT a.session_id FROM sp_jwt_access_tokens a WHERE a.user_type = $1 AND a.user_id = $2 AND a.device_id = $3 AND a.session_id <> $4 AND (EXISTS (SELECT 1 FROM sp_jwt_access_tokens x WHERE x.session_id = a.session_id AND x.user_type = a.user_type AND x.user_id = a.user_id AND x.revoked_at IS NULL) OR EXISTS (SELECT 1 FROM sp_jwt_refresh_tokens x WHERE x.session_id = a.session_id AND x.user_type = a.user_type AND x.user_id = a.user_id AND x.revoked_at IS NULL)) ORDER BY a.session_id";
const DEVICE_ACCESS_PG: &str = "UPDATE sp_jwt_access_tokens SET revoked_at = $1, updated_at = $2 WHERE user_type = $3 AND user_id = $4 AND revoked_at IS NULL AND session_id IN (SELECT session_id FROM (SELECT DISTINCT session_id FROM sp_jwt_access_tokens WHERE user_type = $5 AND user_id = $6 AND device_id = $7) d) AND session_id <> $8";
const DEVICE_REFRESH_PG: &str = "UPDATE sp_jwt_refresh_tokens SET revoked_at = $1, updated_at = $2 WHERE user_type = $3 AND user_id = $4 AND revoked_at IS NULL AND session_id IN (SELECT session_id FROM (SELECT DISTINCT session_id FROM sp_jwt_access_tokens WHERE user_type = $5 AND user_id = $6 AND device_id = $7) d) AND session_id <> $8";
const KNOWN_PG: &str = "SELECT 1 AS present FROM sp_jwt_access_tokens WHERE user_type = $1 AND user_id = $2 AND device_id = $3 LIMIT 1";
const HISTORY_PG: &str =
    "SELECT 1 AS present FROM sp_jwt_access_tokens WHERE user_type = $1 AND user_id = $2 LIMIT 1";

/// The same statement with `?` placeholders (MySQL and SQLite).
fn positional(pg: &str) -> String {
    let mut out = String::new();
    let mut chars = pg.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' && chars.peek().is_some_and(char::is_ascii_digit) {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
            out.push('?');
        } else {
            out.push(c);
        }
    }
    out
}

fn placeholders(text: &str) -> usize {
    text.matches('?').count() + text.matches('$').count()
}

#[test]
fn postgres_session_sql_pins_ownership_predicates_and_row_locks() {
    let sql = SqlTokenStore::render_session_sql(Dialect::Postgres, true);
    assert_eq!(sql.list, LIST_PG);
    assert_eq!(sql.owned_lock.as_deref(), Some(OWNED_LOCK_PG));
    assert_eq!(sql.owned_access, OWNED_ACCESS_PG);
    assert_eq!(sql.owned_refresh, OWNED_REFRESH_PG);
    assert_eq!(sql.device_lock.as_deref(), Some(DEVICE_LOCK_PG));
    assert_eq!(sql.device_write_lock, None);
    assert_eq!(sql.device_live, DEVICE_LIVE_PG);
    assert_eq!(sql.device_access, DEVICE_ACCESS_PG);
    assert_eq!(sql.device_refresh, DEVICE_REFRESH_PG);
    assert_eq!(sql.device_known, KNOWN_PG);
    assert_eq!(sql.login_history, HISTORY_PG);
    assert_eq!(
        SessionSql::ip_ua(Dialect::Postgres, true, true),
        "SELECT 1 AS present FROM sp_jwt_access_tokens WHERE user_type = $1 AND user_id = $2 AND ip_address = $3 AND user_agent = $4 LIMIT 1"
    );
    assert_eq!(
        SessionSql::ip_ua(Dialect::Postgres, false, true),
        "SELECT 1 AS present FROM sp_jwt_access_tokens WHERE user_type = $1 AND user_id = $2 AND ip_address IS NULL AND user_agent = $3 LIMIT 1"
    );
    assert_eq!(
        SessionSql::ip_ua(Dialect::Postgres, false, false),
        "SELECT 1 AS present FROM sp_jwt_access_tokens WHERE user_type = $1 AND user_id = $2 AND ip_address IS NULL AND user_agent IS NULL LIMIT 1"
    );
}

#[test]
fn mysql_session_sql_is_the_same_statements_with_positional_placeholders() {
    let sql = SqlTokenStore::render_session_sql(Dialect::Mysql, true);
    assert_eq!(sql.list, positional(LIST_PG));
    assert_eq!(sql.owned_lock, Some(positional(OWNED_LOCK_PG)));
    assert_eq!(sql.owned_access, positional(OWNED_ACCESS_PG));
    assert_eq!(sql.owned_refresh, positional(OWNED_REFRESH_PG));
    assert_eq!(sql.device_lock, Some(positional(DEVICE_LOCK_PG)));
    assert_eq!(sql.device_write_lock, None);
    assert_eq!(sql.device_live, positional(DEVICE_LIVE_PG));
    assert_eq!(sql.device_access, positional(DEVICE_ACCESS_PG));
    assert_eq!(sql.device_refresh, positional(DEVICE_REFRESH_PG));
    assert_eq!(sql.device_known, positional(KNOWN_PG));
    assert_eq!(sql.login_history, positional(HISTORY_PG));
}

#[test]
fn sqlite_session_sql_has_no_row_locks_and_opens_the_device_revoke_with_a_write() {
    let sql = SqlTokenStore::render_session_sql(Dialect::Sqlite, true);
    assert_eq!(sql.owned_lock, None);
    assert_eq!(sql.device_lock, None);
    assert_eq!(
        sql.device_write_lock.as_deref(),
        Some("UPDATE sp_jwt_access_tokens SET updated_at = updated_at WHERE 1 = 0")
    );
    for text in [
        &sql.list,
        &sql.owned_access,
        &sql.device_live,
        &sql.device_access,
    ] {
        assert!(!text.contains("FOR UPDATE"), "{text}");
    }
    assert_eq!(sql.list, positional(LIST_PG));
    assert_eq!(sql.device_access, positional(DEVICE_ACCESS_PG));
}

#[test]
fn parameter_counts_match_the_documented_binds_in_every_dialect() {
    for d in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
        for (except, extra) in [(false, 0), (true, 1)] {
            let sql = SqlTokenStore::render_session_sql(d, except);
            assert_eq!(placeholders(&sql.list), 5);
            assert_eq!(placeholders(&sql.owned_access), 5);
            assert_eq!(placeholders(&sql.owned_refresh), 5);
            assert_eq!(placeholders(&sql.device_live), 3 + extra);
            assert_eq!(placeholders(&sql.device_access), 7 + extra);
            assert_eq!(placeholders(&sql.device_refresh), 7 + extra);
            if let Some(lock) = &sql.device_lock {
                assert_eq!(placeholders(lock), 5 + extra);
            }
            assert_eq!(placeholders(&sql.device_known), 3);
            assert_eq!(placeholders(&sql.login_history), 2);
        }
    }
}

#[test]
fn every_statement_names_both_owner_columns_for_each_table_it_touches() {
    for d in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
        let sql = SqlTokenStore::render_session_sql(d, true);
        for text in [
            &sql.list,
            &sql.owned_access,
            &sql.owned_refresh,
            &sql.device_live,
            &sql.device_access,
            &sql.device_refresh,
            &sql.device_known,
            &sql.login_history,
        ] {
            assert!(
                text.contains("user_type") && text.contains("user_id"),
                "{text}"
            );
        }
        // an unscoped revoke by session id alone is exactly what these statements must not be
        assert!(!sql.owned_access.ends_with("WHERE session_id = ?"));
        assert!(sql.owned_access.contains("user_type") && sql.owned_refresh.contains("user_id"));
    }
}

#[test]
fn revoke_subject_and_revoke_session_lock_live_refresh_rows_first_on_postgres_and_mysql() {
    let pg = SqlTokenStore::render_revoke_locks(Dialect::Postgres, true);
    assert_eq!(
        pg.session.as_deref(),
        Some(
            "SELECT id FROM sp_jwt_refresh_tokens WHERE session_id = $1 AND revoked_at IS NULL FOR UPDATE"
        )
    );
    assert_eq!(
        pg.subject.as_deref(),
        Some(
            "SELECT id FROM sp_jwt_refresh_tokens WHERE user_type = $1 AND user_id = $2 AND revoked_at IS NULL AND session_id <> $3 FOR UPDATE"
        )
    );
    let plain = SqlTokenStore::render_revoke_locks(Dialect::Postgres, false);
    assert_eq!(
        plain.subject.as_deref(),
        Some(
            "SELECT id FROM sp_jwt_refresh_tokens WHERE user_type = $1 AND user_id = $2 AND revoked_at IS NULL FOR UPDATE"
        )
    );
    let my = SqlTokenStore::render_revoke_locks(Dialect::Mysql, true);
    assert_eq!(
        my.session.as_deref(),
        Some(positional(pg.session.as_deref().unwrap()).as_str())
    );
    assert_eq!(
        my.subject.as_deref(),
        Some(positional(pg.subject.as_deref().unwrap()).as_str())
    );
    let lite = SqlTokenStore::render_revoke_locks(Dialect::Sqlite, true);
    assert_eq!((lite.session, lite.subject), (None, None));
}
