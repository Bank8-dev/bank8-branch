// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Sentin8 Branch - office hierarchy, staff, tellers, cashier sessions,
//! cash allocation and settlement, vault position and cash in transit.
//! See `services/branch/DESIGN.md`.
//! Boot runs on the platform `sentin8-shell` crate; this binary supplies
//! only its registration data, state and routes.

#[allow(dead_code)]
mod admin_ui;
mod auth;
#[allow(dead_code)]
mod config;
// `domain` is a library: lib.rs exposes it whole and the tests exercise every
// function, but this binary reaches only the slice its request handlers serve.
// CI denies warnings, so the remainder would fail the blocking build gate.
#[allow(dead_code)]
mod domain;
#[allow(dead_code)]
mod errors;
#[allow(dead_code)]
mod event_consumer;
mod handlers;
mod openapi;

// The utoipa dump as a fn pointer for registration.rs.
#[cfg_attr(test, allow(dead_code))]
static OPENAPI_DUMP: fn() -> serde_json::Value = || {
    use utoipa::OpenApi as _;
    serde_json::to_value(openapi::BranchOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
};

pub mod policy;
mod registration;
#[allow(dead_code)]
mod seed;
mod server;

use utoipa::OpenApi;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    sentin8::shell::serve(
        sentin8::shell::Sentin8Shell::new("bank8:branch", "BANK8_BRANCH")
            .with_registration(registration::print)
            .with_state(server::build_state)
            .with_own_health()
            .with_router(server::routes)
            .with_openapi(openapi::BranchOpenApi::openapi()),
    )
    .await
}
