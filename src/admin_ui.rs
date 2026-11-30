// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Bank8:Branch Admin UI handlers - SDUI (Server-Driven UI)
//! definitions for the branch admin pages. Icons are Material Icons code
//! points (hex strings), per principles §4.15.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use sentin8::sdui::page::*;
use sentin8::sdui::response::AdminUiResponse;
use sentin8::sdui::widget::*;
use sqlx::Row;

use crate::auth;
use crate::handlers::{set_tenant_context, AppState};

/// GET /v1/admin/ui/{page} - return the SDUI definition for the requested
/// admin page.
#[utoipa::path(
    get,
    path = "/v1/admin/ui/{page}",
    params(
        ("page" = String, Path, description = "SDUI page name"),
        ("target_env_id" = String, Query, description = "Target env (RLS context)")
    ),
    responses(
        (status = 200, description = "SDUI page definition", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks the admin scope"),
    ),
    security(("bank8:branch:admin" = [])),
    tag = "admin-ui",
)]
pub async fn get_admin_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<AdminUiResponse>, (axum::http::StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:admin"),
    )
    .await?;

    let page_def = match page.as_str() {
        "overview" => overview_page(),
        "offices" => offices_page(),
        "staff" => staff_page(),
        "tellers" => tellers_page(),
        "sessions" => sessions_page(),
        "vault" => vault_page(),
        "denominations" => denominations_page(),
        p if sentin8::sdui::policy_page("bank8:branch", p).is_some() => {
            sentin8::sdui::policy_page("bank8:branch", p)
                .expect("policy_page checked in guard")
                .build()
        }
        _ => {
            return Err((
                axum::http::StatusCode::NOT_FOUND,
                format!("Unknown admin UI page: {page}"),
            ))
        }
    };

    Ok(Json(AdminUiResponse::page(page_def)))
}

fn text_card(title: &str, body: &str) -> SduiWidget {
    SduiWidget::Card(WidgetCard {
        title: Some(title.into()),
        subtitle: None,
        children: vec![SduiWidget::Text(WidgetText {
            text: body.into(),
            text_type: WidgetTextType::Body,
            align: TextAlign::Left,
            max_lines: None,
        })],
        actions: vec![],
    })
}

fn column(key: &str, label: &str, sortable: bool) -> WidgetDataTableColumn {
    WidgetDataTableColumn {
        key: key.into(),
        label: label.into(),
        sortable,
        width: None,
        format: None,
    }
}

fn overview_page() -> AdminUiPage {
    AdminPage::new("Branch Overview")
        .widget(text_card(
            "Cash positions",
            "Drawer, vault and in-transit cash are ledger positions - this service holds no cash balance of its own. Expected cash is computed from recorded movements, never from a client-supplied total.",
        ))
        .build()
}

fn offices_page() -> AdminUiPage {
    AdminPage::new("Offices")
        .widget(text_card(
            "Office hierarchy",
            "Offices form a tree with a dot-path, so a subtree is an indexed prefix query rather than a recursive walk. An office with open sessions or active staff cannot be deactivated.",
        ))
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                column("code", "Code", true),
                column("name", "Name", true),
                column("hierarchy", "Hierarchy", true),
                column("parent_id", "Parent", false),
                column("active", "Active", true),
            ],
            data_endpoint: "/offices".into(),
            sortable: true,
            filterable: true,
            page_size: 50,
            empty_message: Some("No offices yet - the branch tree is built, not seeded.".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

fn staff_page() -> AdminUiPage {
    AdminPage::new("Staff")
        .widget(text_card(
            "Staff records",
            "A staff record belongs to one office and carries no credentials: identity and sign-in stay with Sentin8:Auth. A transfer between offices is an audited change.",
        ))
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                column("display_name", "Name", true),
                column("office_id", "Office", false),
                column("is_loan_officer", "Loan officer", true),
                column("status", "Status", true),
            ],
            data_endpoint: "/staff".into(),
            sortable: true,
            filterable: true,
            page_size: 50,
            empty_message: Some("No staff records yet.".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

fn tellers_page() -> AdminUiPage {
    AdminPage::new("Tellers")
        .widget(text_card(
            "Tellers and limits",
            "A teller carries a per-transaction and per-shift cash limit. Limits are enforced before a posting, so authority is structural rather than discovered on a report afterwards.",
        ))
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                column("name", "Teller", true),
                column("office_id", "Office", false),
                column("txn_limit", "Per-transaction limit", true),
                column("shift_limit", "Per-shift limit", true),
                column("status", "Status", true),
            ],
            data_endpoint: "/tellers".into(),
            sortable: true,
            filterable: true,
            page_size: 50,
            empty_message: Some("No tellers yet.".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

fn sessions_page() -> AdminUiPage {
    AdminPage::new("Cashier Sessions")
        .widget(text_card(
            "Shifts",
            "One open session per teller. A close records a physical count by denomination; the variance against expected cash is stored and never adjusted away.",
        ))
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                column("teller_id", "Teller", false),
                column("status", "Status", true),
                column("opened_at", "Opened", true),
                column("closed_at", "Closed", true),
                column("expected_cash", "Expected", true),
                column("counted_cash", "Counted", true),
                column("variance", "Variance", true),
            ],
            data_endpoint: "/cashiers".into(),
            sortable: true,
            filterable: true,
            page_size: 50,
            empty_message: Some("No cashier sessions yet.".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

fn vault_page() -> AdminUiPage {
    AdminPage::new("Vault")
        .widget(text_card(
            "Vault and cash in transit",
            "Vault position is derived from allocation and settlement movements, never typed in. Funds in transit park in a suspense account and land only on receipt, so an unreceived transfer is visible and aged.",
        ))
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                column("name", "Vault", true),
                column("office_id", "Office", false),
                column("ledger_account_id", "Ledger account", false),
            ],
            data_endpoint: "/vaults".into(),
            sortable: true,
            filterable: true,
            page_size: 50,
            empty_message: Some("No vaults yet.".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                column("kind", "Kind", true),
                column("amount", "Amount", true),
                column("denomination", "Currency", true),
                column("status", "Status", true),
                // These two are the transfer's LEDGER POSTINGS, which is what
                // actually distinguishes in-transit from settled: an out
                // posting with no in posting is cash on the road. The table
                // previously asked for `created_at`/`received_at`, columns the
                // response does not carry, so both rendered blank.
                column("out_posting_id", "Out posting", false),
                column("in_posting_id", "In posting", false),
            ],
            data_endpoint: "/vault-transfers".into(),
            sortable: true,
            filterable: true,
            page_size: 50,
            empty_message: Some("No vault transfers yet.".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

fn denominations_page() -> AdminUiPage {
    AdminPage::new("Denominations")
        .widget(text_card(
            "Note and coin catalogue",
            "The physical units a drawer can hold, with their values. A count multiplies units by quantity, so a close totals to a real counted figure rather than an estimate.",
        ))
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                column("denomination", "Denomination", true),
                column("unit_value", "Value", true),
                column("unit_kind", "Kind", true),
            ],
            data_endpoint: "/denominations".into(),
            sortable: true,
            filterable: true,
            page_size: 100,
            empty_message: Some("No denominations configured yet.".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

/// Overview counters for the branch admin landing page.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AdminOverviewStats {
    /// Offices defined.
    pub offices: i64,
    /// Tellers defined.
    pub tellers: i64,
    /// Cashier sessions currently open.
    pub open_sessions: i64,
    /// Sessions closed with a non-zero variance.
    pub unresolved_variances: i64,
    /// The service identifier.
    pub service: String,
}

#[utoipa::path(
    get,
    path = "/v1/admin/overview",
    params(("target_env_id" = String, Query, description = "Target env (RLS context)")),
    responses(
        (status = 200, description = "office/teller/session/variance counts", body = AdminOverviewStats),
        (status = 403, description = "Caller lacks the admin scope"),
    ),
    security(("bank8:branch:admin" = [])),
    tag = "admin-ui",
)]
pub async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminOverviewStats>, (axum::http::StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:admin"),
    )
    .await?;

    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;

    let offices: i64 = sqlx::query("SELECT count(*) AS n FROM offices WHERE env_id = $1")
        .bind(a.env_id())
        .fetch_one(&mut *conn)
        .await
        .map_err(crate::errors::err_db)?
        .get("n");
    let tellers: i64 = sqlx::query("SELECT count(*) AS n FROM tellers WHERE env_id = $1")
        .bind(a.env_id())
        .fetch_one(&mut *conn)
        .await
        .map_err(crate::errors::err_db)?
        .get("n");
    let open_sessions: i64 = sqlx::query(
        "SELECT count(*) AS n FROM cashier_sessions WHERE env_id = $1 AND status = 'open'",
    )
    .bind(a.env_id())
    .fetch_one(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?
    .get("n");
    // A variance the branch has not explained - the number a manager chases.
    let unresolved_variances: i64 = sqlx::query(
        "SELECT count(*) AS n FROM cashier_sessions
          WHERE env_id = $1 AND status = 'closed'
            AND variance IS NOT NULL AND variance <> 0
            AND variance_explained = false",
    )
    .bind(a.env_id())
    .fetch_one(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?
    .get("n");

    Ok(Json(AdminOverviewStats {
        offices,
        tellers,
        open_sessions,
        unresolved_variances,
        service: "bank8:branch".into(),
    }))
}
