// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Bank8:Branch.
//! Output via `--print-registration` flag. See
//! `sentin8/design/sentin8-service-self-registration-design.md`.

use sentin8::registration::{
    AdminScope, AdminUi, AdminUiPage, AuditFinding, ErrorCode, M2mGrant, PgRole, PolicySetDecl,
    Registration, RelationDecl, ServiceActionEntry, SqlMigration,
};

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "bank8:branch:read,bank8:branch:write",
    role: "bank8_branch_service",
    bypass_rls: false,
    // Grants live in the bank8 vertical database only (DBX §6.6
    // database-per-vertical, schema-per-service).
    database: "bank8",
    // Branch owns all its reads. The ledger is reached through its PUBLIC
    // posting API - never a cross-schema grant (branch DESIGN.md §8).
    cross_schema_grants: &[],
}];

/// Workload scope grants (self-registration design §3.11).
///
/// Branch calls the ledger's posting API on the money path, so this
/// workload carries `bank8:ledger:postings:write` explicitly.
const M2M_GRANTS: &[M2mGrant] = &[
    M2mGrant {
        workload: "bank8:branch",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            "sentin8:stat:measure",
            "bank8:ledger:postings:write",
            "bank8:ledger:accounts:read",
        ],
    },
    M2mGrant {
        workload: "bank8:branch-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "branch",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            "sentin8:stat:measure",
            "bank8:ledger:postings:write",
        ],
    },
    M2mGrant {
        workload: "branch-audit",
        scopes: &["sentin8:sys:audit:write"],
    },

    // (design/sentin8-vertical-data-plane-contract.md §VDC.7): the embedded
    // `sentin8-tls` DomainResolver resolves a hostname on a cache miss via Sys
    // `GET /v1/resolve/hostname`, which is Shield-gated on
    // `sentin8:sys:instances:read`. Without this grant the workload presents a
    // valid certificate, sys answers 401, and EVERY non-health route on the
    // service returns 421 Misdirected Request - so the service looks
    // "unreachable" while `/v1/health` still answers 200.
    M2mGrant {
        workload: "bank8-branch-tls",
        scopes: &["sentin8:sys:instances:read"],
    },
];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:offices:read",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:offices:write",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:staff:read",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:staff:write",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:tellers:read",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:tellers:write",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:cashiers:read",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:cashiers:write",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:cash:read",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:cash:write",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:vault:read",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:vault:write",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:policy:read",
    },
    AdminScope::Typed {
        role: "bank8:branch:admin",
        scope: "bank8:branch:policy:write",
    },
];

const ERROR_CODES: &[ErrorCode] = &[
    ErrorCode {
        enum_name: "BranchValidationFailed",
        error_code: "branch_validation_failed",
        status_code: 422,
    },
    ErrorCode {
        enum_name: "BranchSessionNotOpen",
        error_code: "branch_session_not_open",
        status_code: 409,
    },
    ErrorCode {
        enum_name: "BranchNotFound",
        error_code: "branch_not_found",
        status_code: 404,
    },
];

const ADMIN_UI_PAGES: &[AdminUiPage] = &[
    AdminUiPage {
        route: "overview",
        label: "Overview",
        ui_endpoint: "/v1/admin/ui/overview",
        data_endpoint: "/v1/admin/overview",
        icon: "0xe1b1",
    },
    AdminUiPage {
        route: "offices",
        label: "Offices",
        ui_endpoint: "/v1/admin/ui/offices",
        data_endpoint: "/v1/offices",
        icon: "0xe8ef",
    },
    AdminUiPage {
        route: "staff",
        label: "Staff",
        ui_endpoint: "/v1/admin/ui/staff",
        data_endpoint: "/v1/staff",
        icon: "0xe7ef",
    },
    AdminUiPage {
        route: "tellers",
        label: "Tellers",
        ui_endpoint: "/v1/admin/ui/tellers",
        data_endpoint: "/v1/tellers",
        icon: "0xe8c8",
    },
    AdminUiPage {
        route: "sessions",
        label: "Cashier Sessions",
        ui_endpoint: "/v1/admin/ui/sessions",
        data_endpoint: "/v1/cashiers",
        icon: "0xe8df",
    },
    AdminUiPage {
        route: "vault",
        label: "Vault",
        ui_endpoint: "/v1/admin/ui/vault",
        data_endpoint: "/v1/vault/position",
        icon: "0xe1a3",
    },
    AdminUiPage {
        route: "denominations",
        label: "Denominations",
        ui_endpoint: "/v1/admin/ui/denominations",
        data_endpoint: "/v1/denominations",
        icon: "0xe263",
    },
    AdminUiPage {
        route: "policy-sets",
        label: "Policy Sets",
        ui_endpoint: "/v1/admin/ui/policy-sets",
        data_endpoint: "/v1/admin/policy-sets",
        icon: "0xe8b8",
    },
    AdminUiPage {
        route: "policy-decisions",
        label: "Policy Decisions",
        ui_endpoint: "/v1/admin/ui/policy-decisions",
        data_endpoint: "/v1/admin/policy-decisions",
        icon: "0xf070",
    },
    AdminUiPage {
        route: "relations",
        label: "Relations",
        ui_endpoint: "/v1/admin/ui/relations",
        data_endpoint: "/v1/admin/relations",
        icon: "0xe572",
    },
    AdminUiPage {
        route: "attributes",
        label: "Attributes",
        ui_endpoint: "/v1/admin/ui/attributes",
        data_endpoint: "/v1/admin/attributes",
        icon: "0xe8d3",
    },
];

/// Default declarative policy set: action-granular scope permits over the
/// LIVE effective scope set - the exact mirror of the gates this service's
/// handlers evaluate in step 5. Step 5 is the only gate.
pub const SCOPE_MIRROR_POLICIES: &str = "permit(principal, action == Action::\"bank8:branch:offices:read\", resource) when { principal.scopes.contains(\"bank8:branch:offices:read\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:read\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:read\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:read\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:write\", resource) when { principal.scopes.contains(\"bank8:branch:offices:write\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:write\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:write\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:offices:write\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:read\", resource) when { principal.scopes.contains(\"bank8:branch:staff:read\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:read\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:read\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:read\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:write\", resource) when { principal.scopes.contains(\"bank8:branch:staff:write\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:write\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:write\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:staff:write\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:read\", resource) when { principal.scopes.contains(\"bank8:branch:tellers:read\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:read\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:read\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:read\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:write\", resource) when { principal.scopes.contains(\"bank8:branch:tellers:write\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:write\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:write\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:tellers:write\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:read\", resource) when { principal.scopes.contains(\"bank8:branch:cashiers:read\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:read\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:read\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:read\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:write\", resource) when { principal.scopes.contains(\"bank8:branch:cashiers:write\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:write\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:write\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cashiers:write\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:read\", resource) when { principal.scopes.contains(\"bank8:branch:cash:read\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:read\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:read\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:read\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:write\", resource) when { principal.scopes.contains(\"bank8:branch:cash:write\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:write\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:write\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:cash:write\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:read\", resource) when { principal.scopes.contains(\"bank8:branch:vault:read\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:read\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:read\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:read\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:write\", resource) when { principal.scopes.contains(\"bank8:branch:vault:write\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:write\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:write\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:vault:write\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:admin\", resource) when { principal.scopes.contains(\"bank8:branch:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:admin\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:admin\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n\
permit(principal, action == Action::\"bank8:branch:admin\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n";

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "scope-mirror",
    description: "Action-granular scope permits for bank8:branch over the LIVE effective scope set (design §3.1d). Step 5 is the only gate.",
    policies: SCOPE_MIRROR_POLICIES,
    schema: None,
    mode: "enforced",
    default_enabled: true,
}];

/// Default ReBAC relation tuples - none declared by this service today.
const RELATIONS: &[RelationDecl] = &[];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

const AUDIT_FINDINGS: &[AuditFinding] = &[AuditFinding {
    finding: "A cash movement recorded without a ledger posting id",
    recommendation: "Every cash movement must carry `ledger_posting_id` (branch DESIGN.md §8 rule 2). A drawer balance held locally is a second source of truth that must then be reconciled forever.",
}];

const SERVICE_ACTIONS: &[ServiceActionEntry] = &[ServiceActionEntry {
    action: "branch_shift_close",
    service_type: "bank8:branch",
    platform_domain_key: "bank8:branch",
    method: "POST",
    endpoint: "/v1/cashiers/{session_id}/close",
    scope: "bank8:branch:cashiers:write",
}];

/// Print the registration JSON to stdout.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    // The utoipa dump lives OUTSIDE this file (OPENAPI_DUMP static in
    // main.rs/lib.rs).
    #[cfg(not(test))]
    let dump: fn() -> serde_json::Value = crate::OPENAPI_DUMP;
    #[cfg(test)]
    let dump: fn() -> serde_json::Value = || serde_json::Value::Null;

    let reg = Registration {
        service_type: "bank8:branch",
        subdomain: "bank8-branch",
        health_path: "/v1/health",
        exposure: "internal",
        admin_scopes: ADMIN_SCOPES,
        error_codes: ERROR_CODES,
        consent_providers: &[],
        consent_flows: &[],
        policies: POLICIES,
        relations: RELATIONS,
        event_triggers: &[],
        schedules: &[],
        admin_ui: Some(AdminUi {
            label: "Branch",
            icon: "0xe1a3",
            service_flag: "branch",
            pages: ADMIN_UI_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        audit_findings: Some(AUDIT_FINDINGS),
        service_actions: Some(SERVICE_ACTIONS),
        m2m_grants: Some(M2M_GRANTS),
        pg_roles: PG_ROLES,
        openapi_url: "/openapi.json",
        openapi: dump,
    };
    sentin8::registration::print_registration(section, &reg, dump)
}
