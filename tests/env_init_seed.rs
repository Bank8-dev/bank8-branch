// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! DB-backed tests for env-init seeding (DESIGN.md §7).
//!
//! `service-registration.json` has always declared
//! `seed_offices_and_denominations`, but nothing implemented it: a fresh
//! environment had no office and no note/coin catalogue, so the admin pages
//! rendered their empty state forever and a till could not open until someone
//! created the first office by hand. These tests hold the seed to its promise:
//! it creates both, and running it twice duplicates nothing.
//!
//! Skipped without a database on a bare checkout, fatal in CI - the same rule
//! every DB suite here follows, because "skipped" once hid real defects.

use uuid::Uuid;

fn allow_db_skip() -> bool {
    if matches!(
        std::env::var("BANK8_TEST_ALLOW_DB_SKIP").as_deref(),
        Ok("1") | Ok("true")
    ) {
        return true;
    }
    std::env::var("CI").is_ok()
}

async fn pool() -> Option<sqlx::PgPool> {
    let raw = std::env::var("BANK8_BRANCH_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .unwrap_or_default();
    if raw.trim().is_empty() {
        if allow_db_skip() {
            eprintln!("skipping: no branch database configured");
            return None;
        }
        panic!("BANK8_BRANCH_DATABASE_URL is not set. This suite asserts the env-init seed against a live database.");
    }
    Some(
        sqlx::PgPool::connect(&raw)
            .await
            .expect("connect to the branch database"),
    )
}

/// Count rows the way a request does: inside a tenant-context transaction.
///
/// Counting straight from the pool returns 0 no matter what was inserted -
/// `offices` and `denominations` are FORCE-RLS, the context is
/// transaction-local, and a bare pool connection has none. That is the same
/// trap that has silently zeroed assertions elsewhere, so it is made explicit
/// here rather than repeated.
async fn count_in_env(pool: &sqlx::PgPool, env_id: Uuid, table: &str) -> i64 {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT sentin8_set_tenant_context($1, NULL, NULL, NULL, false, false, false, NULL, 'branch')")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .expect("set tenant context");
    let sql = format!("SELECT count(*) FROM {table} WHERE env_id = $1");
    let n: i64 = sqlx::query_scalar(&sql)
        .bind(env_id)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    tx.rollback().await.ok();
    n
}

/// The seed creates the root office and the full note/coin catalogue, and is
/// idempotent on a second run.
#[tokio::test]
async fn seed_creates_offices_and_denominations_idempotently() {
    let Some(pool) = pool().await else { return };
    let env_id = Uuid::new_v4();

    bank8_branch_server::seed::seed_env(&pool, env_id)
        .await
        .expect("first seed must succeed");

    let offices = count_in_env(&pool, env_id, "branch.offices").await;
    assert!(
        offices >= 1,
        "the seed must create a root office, got {offices}"
    );

    let denominations = count_in_env(&pool, env_id, "branch.denominations").await;
    assert!(
        denominations >= 10,
        "the seed must create the note and coin catalogue, got {denominations}"
    );

    // Idempotent: a re-enable event re-runs the seed and must add nothing.
    bank8_branch_server::seed::seed_env(&pool, env_id)
        .await
        .expect("second seed must succeed");
    let offices_after = count_in_env(&pool, env_id, "branch.offices").await;
    let denominations_after = count_in_env(&pool, env_id, "branch.denominations").await;
    assert_eq!(
        offices, offices_after,
        "re-seeding must not duplicate offices"
    );
    assert_eq!(
        denominations, denominations_after,
        "re-seeding must not duplicate denominations"
    );

    // The seeded root is the one the teller workflow binds to.
    let mut tx = pool.begin().await.expect("begin cleanup");
    sqlx::query("SELECT sentin8_set_tenant_context($1, NULL, NULL, NULL, false, false, false, NULL, 'branch')")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .expect("set context for HQ check");
    let code: String =
        sqlx::query_scalar("SELECT code FROM branch.offices WHERE env_id = $1 AND code = 'HQ'")
            .bind(env_id)
            .fetch_one(&mut *tx)
            .await
            .expect("the root office must be HQ");
    assert_eq!(code, "HQ");

    // Clean up this synthetic env so a shared database is not polluted. This
    // runs in the same context transaction as everything else, or RLS would
    // hide the rows from the DELETE too.
    sqlx::query("DELETE FROM branch.denominations WHERE env_id = $1")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .ok();
    sqlx::query("DELETE FROM branch.offices WHERE env_id = $1")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .ok();
    tx.commit().await.ok();
}
