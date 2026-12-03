// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Axum server setup for Branch - shell boot composition.
//! See `services/branch/DESIGN.md` §2.

use crate::handlers::{self, AppState};
use axum::routing::{get, post};
use std::sync::Arc;

/// Build a certificate-presenting HTTP client for one workload
/// (CERTFREE-4V: the TLS handshake IS the identity - no token ever moves).
async fn build_workload_http(auth_issuer: &str, workload: &str) -> anyhow::Result<reqwest::Client> {
    let cert = sentin8::auth::m2m::ensure_workload_certificate(
        auth_issuer,
        workload,
        &sentin8::auth::m2m::platform_ca_path(),
    )
    .await?;
    let mtls = sentin8::middleware::mtls::MtlsConfig::new(
        &cert.ca_cert_path,
        &cert.cert_path,
        &cert.key_path,
    );
    sentin8::middleware::mtls::build_mtls_client(&mtls)
        .map_err(|e| anyhow::anyhow!("workload '{workload}' transport: {e}"))
}

pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let mut config = crate::config::BranchConfig::from_env();

    // The ledger posting transport: the `bank8:branch` workload
    // certificate presents in the TLS handshake and the registry map
    // authorizes `bank8:ledger:postings:write` (registration.rs::M2M_GRANTS).
    // A failed mint leaves the transport absent so the money path fails
    // closed with a 503 instead of degrading to a weaker channel.
    match build_workload_http(&config.sentin8_auth_issuer, "bank8:branch").await {
        Ok(http) => config.ledger_http = Some(http),
        Err(e) => {
            tracing::warn!(error = %e, "branch ledger transport unavailable - money movements will 503")
        }
    }
    let config = Arc::new(config);

    // ── Sentin8:Policy (§4.2b - shell-owned boot). Step 5 is the ONLY gate.
    let policy_engine = core.admin.policy.clone();

    // ── MemBus (principles §4.7 - membus → bus → API). Fail-soft.
    let membus =
        sentin8::membus::ServiceBus::connect("bank8:branch", &core.config.valkey_url).await;

    // ── Bus client (env-init).
    //
    // `service-registration.json` declares `seed_offices_and_denominations` on
    // `sentin8:sys:service:updated`, so the consumer needs a certificate-
    // presenting Bus client. Retries while the fleet boots, the same way the
    // ledger does - a missing client would silently disable env-init again.
    let bus_client = loop {
        match sentin8::bus::client::BusClient::for_workload(
            &config.sentin8_bus_url,
            &config.sentin8_auth_issuer,
            "bank8:branch",
        )
        .await
        {
            Ok(c) => break c,
            Err(e) => {
                tracing::debug!(error = %e, "branch bus client: certificate not ready yet");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    };

    let state = AppState {
        config,
        pool: core.pool.clone(),
        policy: policy_engine.clone(),
        admin: sentin8::shield::admin::SharedAdminState {
            service: "bank8:branch".to_string(),
            pool: core.pool.clone(),
            policy: policy_engine,
            auth_client: Arc::new(core.config.sentin8_auth_client.clone()),
        },
        membus,
        bus_client,
    };

    // Env-init consumer. Spawned AFTER the state is built so a Bus outage can
    // never keep the router from binding.
    crate::event_consumer::spawn(state.pool.clone(), state.bus_client.clone());

    Ok(state)
}

/// Add this service's routes onto the shell-provided router.
pub fn routes(router: axum::Router<AppState>, state: AppState) -> axum::Router<AppState> {
    router
        .route("/v1/health", get(handlers::health))
        // ── Organisation ───────────────────────────────────────────────
        .route(
            "/v1/offices",
            get(handlers::list_offices).post(handlers::create_office),
        )
        .route(
            "/v1/offices/{id}/deactivate",
            post(handlers::deactivate_office),
        )
        .route(
            "/v1/tellers",
            get(handlers::list_tellers).post(handlers::create_teller),
        )
        // ── Cashier sessions ───────────────────────────────────────────
        .route(
            "/v1/cashiers/{teller_id}/open",
            post(handlers::open_session),
        )
        .route("/v1/cashiers", get(handlers::list_cashier_sessions))
        .route("/v1/staff", get(handlers::list_staff))
        .route("/v1/vaults", get(handlers::list_vaults))
        .route("/v1/denominations", get(handlers::list_denominations))
        .route(
            "/v1/cashiers/{session_id}/close",
            post(handlers::close_session),
        )
        .route(
            "/v1/cashiers/{session_id}/shift-summary",
            get(handlers::shift_summary),
        )
        // ── Cash movements ─────────────────────────────────────────────
        .route(
            "/v1/cash-transactions",
            post(handlers::record_cash_movement),
        )
        // ── Vault ──────────────────────────────────────────────────────
        .route(
            "/v1/vault/transfers",
            get(handlers::list_vault_transfers).post(handlers::create_vault_transfer),
        )
        .route(
            "/v1/vault/transfers/{id}/receive",
            post(handlers::receive_vault_transfer),
        )
        // ── Admin UI (SDUI) + policy admin (§3.6) ───────────────────────
        .route("/v1/admin/ui/{*page}", get(crate::admin_ui::get_admin_ui))
        .route("/v1/admin/overview", get(crate::admin_ui::admin_overview))
        // Admin DATA endpoints the SDUI DataTable widgets fetch (the renderer
        // calls `/v1/admin{data_endpoint}`). Without these the operator pages
        // had nothing to render, so a headed admin run showed prose and no
        // branch at all. They alias the public list handlers, so the UI and
        // the API cannot disagree about the shape of an office or a teller.
        .route("/v1/admin/offices", get(handlers::list_offices))
        .route("/v1/admin/tellers", get(handlers::list_tellers))
        .route("/v1/admin/staff", get(handlers::list_staff))
        .route("/v1/admin/cashiers", get(handlers::list_cashier_sessions))
        .route("/v1/admin/vaults", get(handlers::list_vaults))
        .route(
            "/v1/admin/vault-transfers",
            get(handlers::list_vault_transfers),
        )
        .route("/v1/admin/denominations", get(handlers::list_denominations))
        .route(
            "/v1/admin/policy-sets",
            get(sentin8::shield::admin::list_policy_sets::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}",
            get(sentin8::shield::admin::get_policy_set::<AppState>)
                .put(sentin8::shield::admin::put_policy_set::<AppState>)
                .delete(sentin8::shield::admin::delete_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}/test",
            post(sentin8::shield::admin::test_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/enforce",
            post(sentin8::shield::admin::admin_enforce_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/shadow",
            post(sentin8::shield::admin::admin_shadow_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/disable",
            post(sentin8::shield::admin::admin_disable_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/relations",
            get(sentin8::shield::admin::list_relations::<AppState>)
                .put(sentin8::shield::admin::put_relation::<AppState>)
                .delete(sentin8::shield::admin::delete_relation::<AppState>),
        )
        .route(
            "/v1/admin/relations/check",
            get(sentin8::shield::admin::check_relation::<AppState>),
        )
        .route(
            "/v1/admin/attributes",
            get(sentin8::shield::admin::list_attributes::<AppState>)
                .put(sentin8::shield::admin::put_attribute::<AppState>)
                .delete(sentin8::shield::admin::delete_attribute::<AppState>),
        )
        .with_state(state)
}

/// Shared policy-admin surface accessor (§3.6).
impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.admin
    }
}
