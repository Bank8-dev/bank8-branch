// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Policy wiring for Bank8:Branch.
//!
//! The policy contract itself lives in `bank8-policy-harness` so it is written
//! and fixed once rather than eight times. What stays here is the part that is
//! genuinely service-specific: **the list of actions this service's handlers
//! declare**. That list is the claim the coverage check verifies, so sharing it
//! would defeat its purpose.
//!
//! If a handler starts requiring a new action, add it below - the harness fails
//! until the declared scope-mirror permits it.

use bank8_branch_server::registration::SCOPE_MIRROR_POLICIES;

const SERVICE: &str = "bank8:branch";

/// Every action a handler in this service requires. Keep in sync with the
/// `EvalTarget::new(...)` calls in `src/handlers.rs`.
const HANDLER_ACTIONS: &[&str] = &[
    "bank8:branch:cash:read",
    "bank8:branch:cash:write",
    "bank8:branch:cashiers:read",
    "bank8:branch:cashiers:write",
    "bank8:branch:offices:read",
    "bank8:branch:offices:write",
    "bank8:branch:staff:read",
    "bank8:branch:staff:write",
    "bank8:branch:tellers:read",
    "bank8:branch:tellers:write",
    "bank8:branch:vault:write",
];

#[test]
fn the_service_satisfies_the_platform_policy_contract() {
    bank8_policy_harness::assert_policy_contract(SERVICE, SCOPE_MIRROR_POLICIES, HANDLER_ACTIONS);
}
