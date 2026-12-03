//! SPAPI-42 Task 6: rendered SQL per dialect. PostgreSQL and MySQL cannot run offline, so their
//! race-deciding statements are pinned as text here and exercised by the `#[ignore]`d tests in
//! `mfa_sql_live_databases.rs` when `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL` are set.

use sp_jwt_rust::Dialect;
use sp_jwt_rust::modules::mfa::{SqlMfaStore, SqlTotpStore};

fn expected(d: Dialect, text: &str) -> String {
    // `{1}`..`{7}` are the placeholders of the dialect.
    (1..=7).fold(text.to_owned(), |acc, n| {
        acc.replace(
            &format!("{{{n}}}"),
            &match d {
                Dialect::Postgres => format!("${n}"),
                _ => "?".to_owned(),
            },
        )
    })
}

const ALL: [Dialect; 3] = [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite];

#[test]
fn reserve_attempt_sql_is_a_single_conditional_update_on_all_dialects() {
    for d in ALL {
        assert_eq!(
            SqlMfaStore::render_sql(d).reserve_otp_attempt,
            expected(
                d,
                "UPDATE sp_jwt_mfa_otp_codes SET attempts = attempts + 1, updated_at = {1} \
                 WHERE id = {2} AND verified_at IS NULL AND expires_at > {3} \
                 AND attempts < max_attempts"
            ),
            "{d:?}"
        );
        assert_eq!(
            SqlTotpStore::render_sql(d).reserve_attempt,
            expected(
                d,
                "UPDATE sp_jwt_totp_factors SET \
                 locked_until = CASE WHEN failed_attempts + 1 >= {1} THEN {2} ELSE locked_until END, \
                 failed_attempts = CASE WHEN failed_attempts + 1 >= {3} THEN 0 ELSE failed_attempts + 1 END, \
                 updated_at = {4} \
                 WHERE id = {5} AND failed_attempts < {6} \
                 AND (locked_until IS NULL OR locked_until <= {7})"
            ),
            "{d:?}"
        );
    }
}

#[test]
fn consume_statements_have_is_null_guard() {
    for d in ALL {
        let mfa = SqlMfaStore::render_sql(d);
        let totp = SqlTotpStore::render_sql(d);
        assert_eq!(
            mfa.consume_otp,
            expected(
                d,
                "UPDATE sp_jwt_mfa_otp_codes SET verified_at = {1}, updated_at = {2} \
                 WHERE id = {3} AND verified_at IS NULL AND expires_at > {4}"
            ),
            "{d:?}"
        );
        assert_eq!(
            mfa.complete_challenge,
            expected(
                d,
                "UPDATE sp_jwt_mfa_challenges SET completed_at = {1}, updated_at = {2} \
                 WHERE id = {3} AND completed_at IS NULL AND expires_at > {4}"
            ),
            "{d:?}"
        );
        assert_eq!(
            totp.consume_recovery_code,
            expected(
                d,
                "UPDATE sp_jwt_totp_recovery_codes SET used_at = {1}, updated_at = {2} \
                 WHERE id = {3} AND used_at IS NULL"
            ),
            "{d:?}"
        );
        assert_eq!(
            totp.accept_step,
            expected(
                d,
                "UPDATE sp_jwt_totp_factors SET last_used_step = {1}, failed_attempts = 0 \
                 WHERE id = {2} AND (last_used_step IS NULL OR last_used_step < {3})"
            ),
            "{d:?}"
        );
        assert_eq!(
            totp.confirm_factor,
            expected(
                d,
                "UPDATE sp_jwt_totp_factors SET confirmed_at = {1}, last_used_step = {2}, failed_attempts = 0, \
                 locked_until = NULL, updated_at = {3} WHERE id = {4} AND confirmed_at IS NULL"
            ),
            "{d:?}"
        );
    }
}

#[test]
fn no_statement_splices_a_value_and_every_placeholder_is_positional() {
    for d in ALL {
        let all = [
            SqlMfaStore::render_sql(d).complete_challenge,
            SqlMfaStore::render_sql(d).expire_challenge,
            SqlMfaStore::render_sql(d).supersede_otp,
            SqlTotpStore::render_sql(d).reserve_attempt,
        ];
        for text in all {
            assert!(!text.contains('\'') && !text.contains('"'), "{text}");
            assert_eq!(
                text.contains('$'),
                d == Dialect::Postgres,
                "placeholder style: {text}"
            );
        }
    }
}
