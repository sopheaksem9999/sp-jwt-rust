//! SPAPI-48 Task 7: the rendered retention SQL per dialect. PostgreSQL and MySQL cannot run
//! offline, so their statements are pinned as text here and exercised by the `#[ignore]`d tests
//! in `prune_sql_live_databases.rs` when `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL`
//! are set.

use sp_jwt_rust::{Dialect, SqlTokenStore};

#[test]
fn postgres_prune_sql() {
    let s = SqlTokenStore::render_prune_sql(Dialect::Postgres);
    assert_eq!(
        s.count_refresh,
        "SELECT COUNT(*) AS n FROM sp_jwt_refresh_tokens WHERE (expires_at < $1 OR (revoked_at IS NOT NULL AND revoked_at < $2))"
    );
    assert_eq!(
        s.count_access,
        "SELECT COUNT(*) AS n FROM sp_jwt_access_tokens a WHERE (a.expires_at < $1 OR (a.revoked_at IS NOT NULL AND a.revoked_at < $2)) AND NOT EXISTS (SELECT 1 FROM sp_jwt_refresh_tokens r WHERE r.access_token_id = a.id AND NOT (r.expires_at < $3 OR (r.revoked_at IS NOT NULL AND r.revoked_at < $4)))"
    );
    assert_eq!(
        s.delete_refresh,
        "DELETE FROM sp_jwt_refresh_tokens WHERE id IN (SELECT id FROM (SELECT id FROM sp_jwt_refresh_tokens WHERE (expires_at < $1 OR (revoked_at IS NOT NULL AND revoked_at < $2)) ORDER BY expires_at, id LIMIT $3) d)"
    );
    assert_eq!(
        s.delete_access,
        "DELETE FROM sp_jwt_access_tokens WHERE id IN (SELECT id FROM (SELECT a.id FROM sp_jwt_access_tokens a WHERE (a.expires_at < $1 OR (a.revoked_at IS NOT NULL AND a.revoked_at < $2)) AND NOT EXISTS (SELECT 1 FROM sp_jwt_refresh_tokens r WHERE r.access_token_id = a.id) ORDER BY a.expires_at, a.id LIMIT $3) d)"
    );
}

#[test]
fn mysql_and_sqlite_prune_sql_use_positional_placeholders_and_the_same_shape() {
    let postgres = SqlTokenStore::render_prune_sql(Dialect::Postgres);
    for d in [Dialect::Mysql, Dialect::Sqlite] {
        let s = SqlTokenStore::render_prune_sql(d);
        for (mine, pg) in [
            (&s.count_refresh, &postgres.count_refresh),
            (&s.count_access, &postgres.count_access),
            (&s.delete_refresh, &postgres.delete_refresh),
            (&s.delete_access, &postgres.delete_access),
        ] {
            assert!(!mine.contains('$'), "{mine}");
            let numbered = (1..=5).fold(pg.clone(), |t, n| t.replace(&format!("${n}"), "?"));
            assert_eq!(*mine, numbered, "{d:?}");
        }
    }
}

#[test]
fn deletes_bound_their_batch_with_a_limit_inside_a_derived_table() {
    // MySQL/MariaDB reject `LIMIT` in an `IN` subquery and a subquery on the table being
    // deleted from; the derived table with its own LIMIT is what makes the text portable.
    for d in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
        let s = SqlTokenStore::render_prune_sql(d);
        for delete in [&s.delete_refresh, &s.delete_access] {
            assert!(delete.contains("IN (SELECT id FROM (SELECT"), "{delete}");
            assert!(delete.contains(" LIMIT "), "{delete}");
            assert!(delete.ends_with(") d)"), "{delete}");
        }
        // an access row is only deleted when no refresh row points at it
        assert!(s.delete_access.contains(
            "NOT EXISTS (SELECT 1 FROM sp_jwt_refresh_tokens r WHERE r.access_token_id = a.id)"
        ));
        // refresh rows are only ever selected by staleness, never by access row
        assert!(!s.delete_refresh.contains("access_token_id"));
    }
}

#[test]
fn prune_sql_binds_every_value() {
    for d in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
        let s = SqlTokenStore::render_prune_sql(d);
        for text in [
            &s.count_refresh,
            &s.count_access,
            &s.delete_refresh,
            &s.delete_access,
        ] {
            // no literal digits other than the SELECT 1 and the numbered placeholders
            let stripped = text.replace("SELECT 1", "");
            let without_ph: String = stripped
                .split('$')
                .enumerate()
                .map(|(i, part)| {
                    if i == 0 {
                        part.to_owned()
                    } else {
                        part.trim_start_matches(|c: char| c.is_ascii_digit())
                            .to_owned()
                    }
                })
                .collect();
            assert!(!without_ph.chars().any(|c| c.is_ascii_digit()), "{text}");
            assert!(!text.contains('\''), "{text}");
        }
    }
}
