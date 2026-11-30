// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Branch configuration.
//!
//! URLs only - no tokens. Every cash movement is a call to the ledger's
//! PUBLIC posting API, and events leave through the local outbox → shell
//! relay (branch DESIGN.md §5). The ledger client presents this service's
//! workload CERTIFICATE in the TLS handshake (CERTFREE-4V): a failed
//! certificate mint fails the money path closed with a 503 rather than
//! degrading to a weaker channel.

use std::env;

use sentin8::auth::client::{Client as AuthClient, ClientOptions};

/// Branch configuration.
#[derive(Clone)]
pub struct BranchConfig {
    pub port: u16,
    pub database_url: String,
    pub sentin8_auth_issuer: String,
    pub sentin8_auth_jwks_url: String,
    /// Ledger service base URL - the only place cash positions move.
    pub sentin8_ledger_url: String,
    /// Sentin8:Bus base URL - used by the env-init consumer that seeds the
    /// office tree and the note/coin catalogue when the service is enabled
    /// for a new environment.
    pub sentin8_bus_url: String,
    /// Default denomination when a request omits one.
    pub default_denomination: String,
    /// Certificate-presenting transport to the ledger's posting API.
    /// `None` means the client could not be built at boot, so the money
    /// path fails closed.
    pub ledger_http: Option<reqwest::Client>,
    /// Shared Auth client - constructed once so discovery and JWKS caches
    /// are reused across every request.
    pub sentin8_auth_client: AuthClient,
}

impl BranchConfig {
    pub fn from_env() -> Self {
        let cfg = sentin8::config::Sentin8Config::from_env();
        Self {
            port: env::var("BANK8_BRANCH_PORT")
                .expect("BANK8_BRANCH_PORT must be set by captain")
                .parse()
                .expect("BANK8_BRANCH_PORT must be a valid u16"),
            database_url: env::var("BANK8_BRANCH_DATABASE_URL").unwrap_or_else(|_| {
                env::var("DATABASE_URL").unwrap_or_else(|_| {
                    sentin8::config::Sentin8Config::default_database_url().to_string()
                })
            }),
            sentin8_auth_issuer: env::var("SENTIN8_AUTH_ISSUER")
                .unwrap_or_else(|_| cfg.sentin8_auth_issuer()),
            sentin8_auth_jwks_url: env::var("SENTIN8_AUTH_JWKS_URL")
                .unwrap_or_else(|_| cfg.sentin8_auth_jwks_url()),
            // Derive the fully-qualified ledger host from the platform
            // domain, the way Payments does (`cfg.platform_domain`). A bare
            // `https://bank8-ledger` is not resolvable: every posting fails
            // with "error sending request for url", which surfaces as a 502
            // and reads like ledger being down.
            sentin8_ledger_url: env::var("SENTIN8_LEDGER_URL").unwrap_or_else(
                |_| format!("https://{}", cfg.platform_domain("bank8:ledger")),
            ),
            sentin8_bus_url: env::var("SENTIN8_BUS_URL")
                .unwrap_or_else(|_| cfg.sentin8_bus_url()),
            default_denomination: env::var("BANK8_BRANCH_DEFAULT_DENOMINATION")
                .unwrap_or_else(|_| "CAD".into()),
            // Populated by server::build_state once the workload certificate
            // is ensured.
            ledger_http: None,
            sentin8_auth_client: AuthClient::new(ClientOptions {
                base_url: env::var("SENTIN8_AUTH_ISSUER")
                    .unwrap_or_else(|_| cfg.sentin8_auth_issuer()),
                ..Default::default()
            }),
        }
    }
}
