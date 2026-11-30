// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Env-init: seed the office tree and the note/coin catalogue.
//!
//! `service-registration.json` declares `seed_offices_and_denominations` on
//! `sentin8:sys:service:updated`, and NOTHING implemented it - so a fresh
//! environment had no offices and no denominations, while the admin pages,
//! the teller workflow and every cash count all assume both exist. The
//! pages rendered their empty state forever and an operator had to create
//! the first office by hand before a till could open.
//!
//! Env-init is event-driven, not an RPC (AGENTS.md / ledger's
//! `handlers/event_consumer.rs`): Sentin8:Sys emits the event when a service
//! is enabled for an env, this service's Bus consumer receives it, and the
//! seed below runs idempotently. Re-enabling the service re-runs it without
//! duplicating anything, so an operator's edits survive.

use sqlx::PgPool;
use uuid::Uuid;

use crate::handlers::set_tenant_context;

/// The event payload Sentin8:Sys publishes.
#[derive(Debug, serde::Deserialize)]
pub struct ServiceUpdatedPayload {
    pub env_id: Uuid,
    pub service: String,
    pub enabled: bool,
    #[serde(default)]
    pub config: serde_json::Value,
}

/// The Canadian note and coin set, in minor-unit-free `unit_value` form.
///
/// Values are the FACE values a drawer counts; the catalogue is per env so a
/// jurisdiction can add or retire a unit without a code change.
const DENOMINATIONS: &[(&str, &str, &str)] = &[
    // (denomination label, unit_value, unit_kind)
    ("100.00", "100.00", "note"),
    ("50.00", "50.00", "note"),
    ("20.00", "20.00", "note"),
    ("10.00", "10.00", "note"),
    ("5.00", "5.00", "note"),
    ("2.00", "2.00", "coin"),
    ("1.00", "1.00", "coin"),
    ("0.25", "0.25", "coin"),
    ("0.10", "0.10", "coin"),
    ("0.05", "0.05", "coin"),
];

/// Seed one env's offices and denominations. Idempotent.
pub async fn seed_env(pool: &PgPool, env_id: Uuid) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    set_tenant_context(&mut tx, env_id).await;

    // The root office. `hierarchy` is the dot-path the service queries by
    // prefix, so it must be written in the same shape the create path uses.
    sqlx::query(
        r#"INSERT INTO offices (env_id, code, name, hierarchy, active)
           VALUES ($1, 'HQ', 'Head Office', '.HQ.', true)
           ON CONFLICT (env_id, code) DO NOTHING"#,
    )
    .bind(env_id)
    .execute(&mut *tx)
    .await?;

    let mut seeded_denominations = 0u64;
    for (label, value, kind) in DENOMINATIONS {
        let amount: rust_decimal::Decimal = value
            .parse()
            .expect("DENOMINATIONS unit_value must be a decimal literal");
        let inserted = sqlx::query(
            r#"INSERT INTO denominations
                   (env_id, denomination, unit_value, unit_kind)
               VALUES ($1, $2, $3, $4)
               ON CONFLICT (env_id, denomination, unit_value) DO NOTHING"#,
        )
        .bind(env_id)
        .bind(label)
        .bind(amount)
        .bind(kind)
        .execute(&mut *tx)
        .await?;
        seeded_denominations += inserted.rows_affected();
    }

    tx.commit().await?;
    tracing::info!(
        env_id = %env_id,
        denominations = seeded_denominations,
        "env-init: offices and denominations seeded"
    );
    Ok(())
}

/// Handle one `sentin8:sys:service:updated` message.
pub async fn seed_for_service_event(
    pool: &PgPool,
    msg: &sentin8::bus::contracts::Message,
) {
    if msg.event_type != "sentin8:sys:service:updated" {
        return;
    }
    let parsed: ServiceUpdatedPayload = match serde_json::from_value(msg.payload.clone()) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "branch env-init: malformed sys:service:updated payload");
            return;
        }
    };
    if parsed.service != "branch" || !parsed.enabled {
        return;
    }
    // Only the platform may mint `sentin8:sys:*` events; verify provenance
    // before writing to a tenant env (defence in depth - the Bus produce-side
    // gate is the structural control).
    if let Err(reason) = sentin8::bus::client::BusClient::require_publisher(msg) {
        // A message minted BEFORE the publisher stamp was introduced can
        // never pass this check, and the consumer replays the whole stream on
        // every reconnect - so a per-message warning would emit the same line
        // forever and bury the real signal. Warn ONCE per process, then stay
        // quiet: the skip itself is still enforced for every message.
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                reason = %reason,
                "branch env-init: skipping messages that predate the publisher \
                 stamp (expected on a replayed stream; logged once)"
            );
        });
        return;
    }
    if let Err(e) = seed_env(pool, parsed.env_id).await {
        tracing::warn!(error = %e, env_id = %parsed.env_id, "branch env-init: seed failed");
    }
}
