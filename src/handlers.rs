// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Branch HTTP handlers - offices, staff, tellers, cashier sessions, cash
//! movements, vault transfers and denominations. See branch DESIGN.md §4.
//!
//! Every handler: verify (steps 1-4) → Shield gate (step 5, the ONLY gate)
//! → same-transaction tenant context → explicit `WHERE env_id`.
//!
//! Cash moves ONLY by calling the ledger's public posting API. This module
//! never holds a cash balance.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth;
use crate::config::BranchConfig;
use crate::domain::{self, CountLine, MovementKind, RecordedMovement, TransferStatus};
use crate::policy::Engine;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<BranchConfig>,
    pub pool: sqlx::PgPool,
    /// Shield policy engine - step 5 is the ONLY gate.
    pub policy: Arc<Engine>,
    /// Shared Sentin8:Policy admin surface (§3.6).
    pub admin: sentin8::shield::admin::SharedAdminState,
    /// MemBus handle (principles §4.7 - membus → bus → API).
    pub membus: sentin8::membus::ServiceBus,
    /// Certificate-presenting Bus client - the env-init consumer's transport.
    pub bus_client: sentin8::bus::client::BusClient,
}

/// Set the transaction-local RLS tenant context on a connection
/// (architecture-principles §4.3d).
pub(crate) async fn set_tenant_context(conn: &mut sqlx::PgConnection, env_id: Uuid) {
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1, NULL, NULL, NULL, false, false, false, NULL, 'branch')")
        .bind(env_id)
        .execute(conn)
        .await;
}

/// Emit a branch event through both tiers (DESIGN.md §5 - membus → bus).
pub(crate) async fn emit_event(
    state: &AppState,
    env_id: Uuid,
    event_type: &str,
    payload: serde_json::Value,
) {
    state
        .membus
        .publish_pubsub("branch", event_type, payload.clone())
        .await;
    if let Err(e) = sentin8::bus::outbox::insert_outbox_row_pool(
        &state.pool,
        env_id,
        "branch",
        event_type,
        &payload,
    )
    .await
    {
        tracing::warn!(error = %e, event_type = %event_type, "bank8:branch: failed to emit outbox event");
    }
}

// ── Health ────────────────────────────────────────────────────────────────

#[utoipa::path(get, path = "/v1/health", responses((status = 200, body = sentin8::middleware::health::LiveHealth)))]
/// `GET /v1/health` - service health payload.
///
/// Carries the binary's build identity (`version`/`build`) so Sentin8:Captain's
/// monitor can populate the VERSION column for this instance. It reports the
/// consuming BINARY's identity, never a shared crate's: captain reads these two
/// top-level keys off this exact response, and a service that omits them shows
/// blank in `make status` even while it is healthy and serving traffic.
pub async fn health() -> Json<sentin8::middleware::health::LiveHealth> {
    Json(sentin8::middleware::health::LiveHealth {
        status: "ok".to_string(),
        service: Some("branch".to_string()),
        version: Some(sentin8::build_info::id()),
        build: Some(sentin8::build_info::build_hash().to_string()),
        active_connections: None,
    })
}

// ── Offices ───────────────────────────────────────────────────────────────

/// An office in the branch hierarchy.
#[derive(Debug, Serialize, ToSchema)]
pub struct OfficeResponse {
    pub id: Uuid,
    pub code: String,
    pub name: String,
    pub hierarchy: String,
    pub parent_id: Option<Uuid>,
    pub active: bool,
}

/// Create an office.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateOfficeRequest {
    pub code: String,
    pub name: String,
    pub parent_id: Option<Uuid>,
}

const OFFICE_COLUMNS: &str = "id, code, name, hierarchy, parent_id, active";

fn row_to_office(row: &sqlx::postgres::PgRow) -> OfficeResponse {
    OfficeResponse {
        id: row.get("id"),
        code: row.get("code"),
        name: row.get("name"),
        hierarchy: row.get("hierarchy"),
        parent_id: row.get("parent_id"),
        active: row.get("active"),
    }
}

/// `GET /v1/offices` - list offices (optionally one subtree).
#[utoipa::path(
    get,
    path = "/v1/offices",
    params(("under" = Option<Uuid>, Query, description = "Restrict to this office's subtree")),
    responses(
        (status = 200, body = [OfficeResponse]),
        (status = 403, description = "Missing bank8:branch:offices:read scope"),
    ),
    security(("bank8:branch:offices:read" = [])),
    tag = "branch",
)]
pub async fn list_offices(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<ListOfficesQuery>,
) -> Result<Json<Vec<OfficeResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:offices:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;

    // A subtree is a prefix scan on the dot-path, not a recursive walk.
    let rows = if let Some(under) = q.under {
        let path: Option<String> =
            sqlx::query_scalar("SELECT hierarchy FROM offices WHERE id = $1 AND env_id = $2")
                .bind(under)
                .bind(a.env_id())
                .fetch_optional(&mut *conn)
                .await
                .map_err(crate::errors::err_db)?;
        let Some(path) = path else {
            return Err((StatusCode::NOT_FOUND, "office not found".into()));
        };
        sqlx::query(&format!(
            "SELECT {OFFICE_COLUMNS} FROM offices
              WHERE env_id = $1 AND hierarchy LIKE $2 ORDER BY hierarchy"
        ))
        .bind(a.env_id())
        .bind(domain::subtree_prefix(&path))
        .fetch_all(&mut *conn)
        .await
        .map_err(crate::errors::err_db)?
    } else {
        sqlx::query(&format!(
            "SELECT {OFFICE_COLUMNS} FROM offices WHERE env_id = $1 ORDER BY hierarchy LIMIT 500"
        ))
        .bind(a.env_id())
        .fetch_all(&mut *conn)
        .await
        .map_err(crate::errors::err_db)?
    };
    Ok(Json(rows.iter().map(row_to_office).collect()))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ListOfficesQuery {
    pub under: Option<Uuid>,
}

/// `POST /v1/offices` - create an office under an optional parent.
#[utoipa::path(
    post,
    path = "/v1/offices",
    request_body = CreateOfficeRequest,
    responses(
        (status = 200, body = OfficeResponse),
        (status = 404, description = "Parent office not found"),
        (status = 409, description = "Office code already exists"),
    ),
    security(("bank8:branch:offices:write" = [])),
    tag = "branch",
)]
pub async fn create_office(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateOfficeRequest>,
) -> Result<Json<OfficeResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:offices:write"),
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;

    let parent_hierarchy: Option<String> = match req.parent_id {
        Some(parent_id) => {
            let h: Option<String> =
                sqlx::query_scalar("SELECT hierarchy FROM offices WHERE id = $1 AND env_id = $2")
                    .bind(parent_id)
                    .bind(a.env_id())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(crate::errors::err_db)?;
            match h {
                Some(h) => Some(h),
                None => return Err((StatusCode::NOT_FOUND, "parent office not found".into())),
            }
        }
        None => None,
    };
    let hierarchy = domain::hierarchy_path(parent_hierarchy.as_deref(), &req.code);

    let row = sqlx::query(&format!(
        r#"INSERT INTO offices (env_id, code, name, hierarchy, parent_id)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (env_id, code) DO NOTHING
           RETURNING {OFFICE_COLUMNS}"#
    ))
    .bind(a.env_id())
    .bind(req.code.trim())
    .bind(req.name.trim())
    .bind(&hierarchy)
    .bind(req.parent_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            format!("office code {} already exists", req.code),
        ));
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:branch:office:created",
        serde_json::json!({ "office_id": row.get::<Uuid, _>("id"), "code": req.code }),
    )
    .await;
    Ok(Json(row_to_office(&row)))
}

/// `POST /v1/offices/{id}/deactivate` - retire an office with no open work.
#[utoipa::path(
    post,
    path = "/v1/offices/{id}/deactivate",
    params(("id" = Uuid, Path, description = "Office id")),
    responses(
        (status = 200, body = OfficeResponse),
        (status = 409, description = "Office still has active staff or open sessions"),
        (status = 404, description = "Not found"),
    ),
    security(("bank8:branch:offices:write" = [])),
    tag = "branch",
)]
pub async fn deactivate_office(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<OfficeResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:offices:write"),
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;

    // Open work blocks retirement - otherwise cash becomes unreconcilable.
    let open_sessions: i64 = sqlx::query_scalar(
        r#"SELECT count(*) FROM cashier_sessions s
             JOIN tellers t ON t.id = s.teller_id
            WHERE s.env_id = $1 AND t.office_id = $2 AND s.status = 'open'"#,
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    if open_sessions > 0 {
        return Err((
            StatusCode::CONFLICT,
            format!("office has {open_sessions} open cashier session(s)"),
        ));
    }
    let active_staff: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM staff WHERE env_id = $1 AND office_id = $2 AND status = 'active'",
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    if active_staff > 0 {
        return Err((
            StatusCode::CONFLICT,
            format!("office has {active_staff} active staff member(s)"),
        ));
    }

    let row = sqlx::query(&format!(
        "UPDATE offices SET active = false, updated_at = now()
          WHERE id = $1 AND env_id = $2 RETURNING {OFFICE_COLUMNS}"
    ))
    .bind(id)
    .bind(a.env_id())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?
    .ok_or((StatusCode::NOT_FOUND, "office not found".into()))?;
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:branch:office:updated",
        serde_json::json!({ "office_id": id, "active": false }),
    )
    .await;
    Ok(Json(row_to_office(&row)))
}

// ── Tellers ───────────────────────────────────────────────────────────────

/// A teller.
#[derive(Debug, Serialize, ToSchema)]
pub struct TellerResponse {
    pub id: Uuid,
    pub office_id: Uuid,
    pub name: String,
    pub drawer_account_id: Option<Uuid>,
    pub txn_limit: Decimal,
    pub shift_limit: Decimal,
    pub status: String,
}

/// Create a teller.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateTellerRequest {
    pub office_id: Uuid,
    pub name: String,
    pub drawer_account_id: Option<Uuid>,
    #[serde(default)]
    pub txn_limit: Option<Decimal>,
    #[serde(default)]
    pub shift_limit: Option<Decimal>,
}

const TELLER_COLUMNS: &str =
    "id, office_id, name, drawer_account_id, txn_limit, shift_limit, status";

fn row_to_teller(row: &sqlx::postgres::PgRow) -> TellerResponse {
    TellerResponse {
        id: row.get("id"),
        office_id: row.get("office_id"),
        name: row.get("name"),
        drawer_account_id: row.get("drawer_account_id"),
        txn_limit: row.get("txn_limit"),
        shift_limit: row.get("shift_limit"),
        status: row.get("status"),
    }
}

/// `GET /v1/tellers` - list tellers.
#[utoipa::path(
    get,
    path = "/v1/tellers",
    responses(
        (status = 200, body = [TellerResponse]),
        (status = 403, description = "Missing bank8:branch:tellers:read scope"),
    ),
    security(("bank8:branch:tellers:read" = [])),
    tag = "branch",
)]
pub async fn list_tellers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<TellerResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:tellers:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(&format!(
        "SELECT {TELLER_COLUMNS} FROM tellers WHERE env_id = $1 ORDER BY name LIMIT 500"
    ))
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(rows.iter().map(row_to_teller).collect()))
}

/// `POST /v1/tellers` - create a teller with cash limits.
#[utoipa::path(
    post,
    path = "/v1/tellers",
    request_body = CreateTellerRequest,
    responses(
        (status = 200, body = TellerResponse),
        (status = 404, description = "Office not found"),
        (status = 409, description = "A teller with this name exists in the office"),
        (status = 422, description = "Negative limit"),
    ),
    security(("bank8:branch:tellers:write" = [])),
    tag = "branch",
)]
pub async fn create_teller(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateTellerRequest>,
) -> Result<Json<TellerResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:tellers:write"),
    )
    .await?;

    let txn_limit = req.txn_limit.unwrap_or(Decimal::ZERO);
    let shift_limit = req.shift_limit.unwrap_or(Decimal::ZERO);
    if txn_limit < Decimal::ZERO || shift_limit < Decimal::ZERO {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "limits must be >= 0 (0 means unlimited)".into(),
        ));
    }

    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;

    let office: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM offices WHERE id = $1 AND env_id = $2 AND active = true",
    )
    .bind(req.office_id)
    .bind(a.env_id())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    if office.is_none() {
        return Err((StatusCode::NOT_FOUND, "active office not found".into()));
    }

    let row = sqlx::query(&format!(
        r#"INSERT INTO tellers
             (env_id, office_id, name, drawer_account_id, txn_limit, shift_limit)
           VALUES ($1,$2,$3,$4,$5,$6)
           ON CONFLICT (env_id, office_id, name) DO NOTHING
           RETURNING {TELLER_COLUMNS}"#
    ))
    .bind(a.env_id())
    .bind(req.office_id)
    .bind(req.name.trim())
    .bind(req.drawer_account_id)
    .bind(txn_limit)
    .bind(shift_limit)
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            format!("teller {} already exists in this office", req.name),
        ));
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:branch:teller:created",
        serde_json::json!({ "teller_id": row.get::<Uuid, _>("id"), "office_id": req.office_id }),
    )
    .await;
    Ok(Json(row_to_teller(&row)))
}

// ── Cashier sessions ──────────────────────────────────────────────────────

/// A cashier session.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionResponse {
    pub id: Uuid,
    pub teller_id: Uuid,
    pub status: String,
    pub opened_at: chrono::DateTime<chrono::Utc>,
    pub closed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub expected_cash: Option<Decimal>,
    pub counted_cash: Option<Decimal>,
    pub variance: Option<Decimal>,
}

/// `POST /v1/cashiers/{teller_id}/open` - open a shift.
#[utoipa::path(
    post,
    path = "/v1/cashiers/{teller_id}/open",
    params(("teller_id" = Uuid, Path, description = "Teller id")),
    responses(
        (status = 200, body = SessionResponse),
        (status = 404, description = "Teller not found or inactive"),
        (status = 409, description = "This teller already has an open session"),
    ),
    security(("bank8:branch:cashiers:write" = [])),
    tag = "branch",
)]
pub async fn open_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(teller_id): Path<Uuid>,
) -> Result<Json<SessionResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:cashiers:write"),
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;

    let teller: Option<String> =
        sqlx::query_scalar("SELECT status FROM tellers WHERE id = $1 AND env_id = $2")
            .bind(teller_id)
            .bind(a.env_id())
            .fetch_optional(&mut *tx)
            .await
            .map_err(crate::errors::err_db)?;
    match teller.as_deref() {
        None => return Err((StatusCode::NOT_FOUND, "teller not found".into())),
        Some("active") => {}
        Some(other) => {
            return Err((
                StatusCode::CONFLICT,
                format!("teller is '{other}' and cannot open a session"),
            ))
        }
    }

    // The partial unique index enforces one open session per teller; DO
    // NOTHING turns the race into a clean conflict rather than a 500.
    let row = sqlx::query(
        r#"INSERT INTO cashier_sessions (env_id, teller_id, status, opened_by)
           VALUES ($1, $2, 'open', $3)
           ON CONFLICT DO NOTHING
           RETURNING id, teller_id, status, opened_at, closed_at,
                     expected_cash, counted_cash, variance"#,
    )
    .bind(a.env_id())
    .bind(teller_id)
    .bind(a.subject())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    // Idempotent open: a teller may hold at most one open session, so a repeat
    // open returns the session that IS open rather than a bare 409. The 409
    // gave the caller no way to learn the session id - the drawer they must
    // count - which made "open" unusable after any interrupted shift and left
    // a crashed run poisoning every later one for that teller.
    let row = match row {
        Some(row) => row,
        None => {
            let existing = sqlx::query(
                r#"SELECT id, teller_id, status, opened_at, closed_at,
                          expected_cash, counted_cash, variance
                     FROM cashier_sessions
                    WHERE teller_id = $1 AND status = 'open'
                    ORDER BY opened_at DESC LIMIT 1"#,
            )
            .bind(teller_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(crate::errors::err_db)?;
            match existing {
                Some(row) => {
                    tx.commit().await.map_err(crate::errors::err_db)?;
                    return Ok(Json(SessionResponse {
                        id: row.get("id"),
                        teller_id: row.get("teller_id"),
                        status: row.get("status"),
                        opened_at: row.get("opened_at"),
                        closed_at: row.get("closed_at"),
                        expected_cash: row.get("expected_cash"),
                        counted_cash: row.get("counted_cash"),
                        variance: row.get("variance"),
                    }));
                }
                None => {
                    return Err((
                        StatusCode::CONFLICT,
                        "this teller already has an open cashier session".into(),
                    ))
                }
            }
        }
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:branch:cashier:opened",
        serde_json::json!({ "session_id": row.get::<Uuid, _>("id"), "teller_id": teller_id }),
    )
    .await;

    Ok(Json(SessionResponse {
        id: row.get("id"),
        teller_id: row.get("teller_id"),
        status: row.get("status"),
        opened_at: row.get("opened_at"),
        closed_at: row.get("closed_at"),
        expected_cash: row.get("expected_cash"),
        counted_cash: row.get("counted_cash"),
        variance: row.get("variance"),
    }))
}

/// Close request: the physical count, by denomination.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CloseSessionRequest {
    /// Counted denominations. When omitted, `counted_total` is used instead.
    #[serde(default)]
    pub counted: Vec<CountLineRequest>,
    /// A single counted total when the terminal does not break out notes.
    #[serde(default)]
    pub counted_total: Option<Decimal>,
}

/// One counted denomination line.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
pub struct CountLineRequest {
    pub unit_value: Decimal,
    pub quantity: i32,
}

/// `POST /v1/cashiers/{session_id}/close` - count out and record variance.
///
/// Expected cash is computed from the movements this service RECORDED for
/// the session - never from a client-supplied total. The client supplies a
/// count; the variance is the difference and is always stored.
#[utoipa::path(
    post,
    path = "/v1/cashiers/{session_id}/close",
    params(("session_id" = Uuid, Path, description = "Cashier session id")),
    request_body = CloseSessionRequest,
    responses(
        (status = 200, body = SessionResponse),
        (status = 404, description = "Session not found"),
        (status = 409, description = "Session is not open, or no count supplied"),
    ),
    security(("bank8:branch:cashiers:write" = [])),
    tag = "branch",
)]
pub async fn close_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<Uuid>,
    Json(req): Json<CloseSessionRequest>,
) -> Result<Json<SessionResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:cashiers:write"),
    )
    .await?;

    // A count is mandatory: a shift cannot close on an assumption.
    let counted = match req.counted_total {
        Some(total) => total,
        None => {
            if req.counted.is_empty() {
                return Err((
                    StatusCode::CONFLICT,
                    "a shift close requires a physical count (counted or counted_total)".into(),
                ));
            }
            let lines: Vec<CountLine> = req
                .counted
                .iter()
                .map(|c| CountLine {
                    unit_value: c.unit_value,
                    quantity: c.quantity,
                })
                .collect();
            domain::count_total(&lines)
        }
    };

    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;

    let session = sqlx::query(
        "SELECT id, teller_id, status FROM cashier_sessions
          WHERE id = $1 AND env_id = $2 FOR UPDATE",
    )
    .bind(session_id)
    .bind(a.env_id())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?
    .ok_or((StatusCode::NOT_FOUND, "cashier session not found".into()))?;

    let status: String = session.get("status");
    if status != "open" {
        return Err((
            StatusCode::CONFLICT,
            format!("session is '{status}' and cannot be closed"),
        ));
    }

    // Record the count lines (the physical evidence behind the variance).
    for line in &req.counted {
        sqlx::query(
            r#"INSERT INTO denomination_counts
                 (env_id, session_id, denomination, unit_value, quantity)
               VALUES ($1,$2,$3,$4,$5)"#,
        )
        .bind(a.env_id())
        .bind(session_id)
        .bind(state.config.default_denomination.clone())
        .bind(line.unit_value)
        .bind(line.quantity)
        .execute(&mut *tx)
        .await
        .map_err(crate::errors::err_db)?;
    }

    // Expected cash from RECORDED movements, not from the client.
    let movements = load_session_movements(&mut tx, a.env_id(), session_id).await?;
    let close = domain::close_shift(&movements, counted);

    let row = sqlx::query(
        r#"UPDATE cashier_sessions
              SET status = 'closed', closed_at = now(), closed_by = $3,
                  expected_cash = $4, counted_cash = $5, variance = $6
            WHERE id = $1 AND env_id = $2 AND status = 'open'
            RETURNING id, teller_id, status, opened_at, closed_at,
                      expected_cash, counted_cash, variance"#,
    )
    .bind(session_id)
    .bind(a.env_id())
    .bind(a.subject())
    .bind(close.expected)
    .bind(close.counted)
    .bind(close.variance)
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            "session was closed concurrently".into(),
        ));
    };
    tx.commit().await.map_err(crate::errors::err_db)?;

    emit_event(
        &state,
        a.env_id(),
        "bank8:branch:cashier:closed",
        serde_json::json!({
            "session_id": session_id,
            "expected": close.expected.to_string(),
            "counted": close.counted.to_string(),
            "variance": close.variance.to_string(),
        }),
    )
    .await;
    if !close.is_balanced() {
        emit_event(
            &state,
            a.env_id(),
            "bank8:branch:cash:variance",
            serde_json::json!({
                "session_id": session_id,
                "variance": close.variance.to_string(),
            }),
        )
        .await;
    }

    Ok(Json(SessionResponse {
        id: row.get("id"),
        teller_id: row.get("teller_id"),
        status: row.get("status"),
        opened_at: row.get("opened_at"),
        closed_at: row.get("closed_at"),
        expected_cash: row.get("expected_cash"),
        counted_cash: row.get("counted_cash"),
        variance: row.get("variance"),
    }))
}

/// The session's recorded movements, for shift arithmetic.
async fn load_session_movements(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    session_id: Uuid,
) -> Result<Vec<RecordedMovement>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT kind, amount FROM cash_transactions WHERE env_id = $1 AND session_id = $2",
    )
    .bind(env_id)
    .bind(session_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            MovementKind::from_str(&r.get::<String, _>("kind")).map(|kind| RecordedMovement {
                kind,
                amount: r.get("amount"),
            })
        })
        .collect())
}

/// A session's shift summary - server-generated, immutable after close.
#[derive(Debug, Serialize, ToSchema)]
pub struct ShiftSummary {
    pub session_id: Uuid,
    pub teller_id: Uuid,
    pub status: String,
    pub movements: Vec<ShiftMovement>,
    pub expected_cash: Decimal,
    pub counted_cash: Option<Decimal>,
    pub variance: Option<Decimal>,
}

/// One movement in a shift summary.
#[derive(Debug, Serialize, ToSchema)]
pub struct ShiftMovement {
    pub kind: String,
    pub amount: Decimal,
    pub denomination: String,
    pub ledger_posting_id: Uuid,
}

/// `GET /v1/cashiers/{session_id}/shift-summary` - the server-generated
/// record of a shift.
#[utoipa::path(
    get,
    path = "/v1/cashiers/{session_id}/shift-summary",
    params(("session_id" = Uuid, Path, description = "Cashier session id")),
    responses(
        (status = 200, body = ShiftSummary),
        (status = 404, description = "Session not found"),
    ),
    security(("bank8:branch:cashiers:read" = [])),
    tag = "branch",
)]
pub async fn shift_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<Uuid>,
) -> Result<Json<ShiftSummary>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:cashiers:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;

    let session = sqlx::query(
        "SELECT id, teller_id, status, expected_cash, counted_cash, variance
           FROM cashier_sessions WHERE id = $1 AND env_id = $2",
    )
    .bind(session_id)
    .bind(a.env_id())
    .fetch_optional(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?
    .ok_or((StatusCode::NOT_FOUND, "cashier session not found".into()))?;

    let rows = sqlx::query(
        "SELECT kind, amount, denomination, ledger_posting_id
           FROM cash_transactions WHERE env_id = $1 AND session_id = $2
          ORDER BY created_at",
    )
    .bind(a.env_id())
    .bind(session_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    let movements: Vec<ShiftMovement> = rows
        .iter()
        .map(|r| ShiftMovement {
            kind: r.get("kind"),
            amount: r.get("amount"),
            denomination: r.get("denomination"),
            ledger_posting_id: r.get("ledger_posting_id"),
        })
        .collect();

    // Recompute the expectation so a closed summary is reproducible at any
    // time, not merely replayed from a stored number.
    let recorded: Vec<RecordedMovement> = movements
        .iter()
        .filter_map(|m| {
            MovementKind::from_str(&m.kind).map(|kind| RecordedMovement {
                kind,
                amount: m.amount,
            })
        })
        .collect();
    let expected = domain::expected_cash(&recorded);

    Ok(Json(ShiftSummary {
        session_id,
        teller_id: session.get("teller_id"),
        status: session.get("status"),
        movements,
        expected_cash: expected,
        counted_cash: session.get("counted_cash"),
        variance: session.get("variance"),
    }))
}

// ── Cash movements ────────────────────────────────────────────────────────

/// Record a cash movement.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CashMovementRequest {
    pub session_id: Uuid,
    /// `cash_deposit` | `cash_withdrawal` | `allocation` | `settlement` |
    /// `vault_out` | `vault_in`.
    pub kind: String,
    pub amount: Decimal,
    /// The counterparty ledger account (customer, vault, or suspense).
    pub counterparty_account_id: Uuid,
    #[serde(default)]
    pub denomination: Option<String>,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Ack for a cash movement.
#[derive(Debug, Serialize, ToSchema)]
pub struct CashMovementAck {
    pub transaction_id: Uuid,
    pub session_id: Uuid,
    pub kind: String,
    pub amount: Decimal,
    pub ledger_posting_id: Uuid,
    pub expected_cash_after: Decimal,
}

/// `POST /v1/cash-transactions` - record one cash movement.
///
/// Pre-posting guards: an open session, a positive amount, the teller's
/// per-transaction limit, and (for outflows) sufficient drawer cash. Then
/// ONE ledger posting against the seeded cash/clearing/suspense accounts.
#[utoipa::path(
    post,
    path = "/v1/cash-transactions",
    request_body = CashMovementRequest,
    responses(
        (status = 200, body = CashMovementAck),
        (status = 404, description = "Session not found"),
        (status = 409, description = "Session not open"),
        (status = 422, description = "Limit exceeded, insufficient drawer cash, or unknown kind"),
        (status = 503, description = "Ledger transport unavailable"),
        (status = 502, description = "Ledger refused the posting"),
    ),
    security(("bank8:branch:cash:write" = [])),
    tag = "branch",
)]
pub async fn record_cash_movement(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CashMovementRequest>,
) -> Result<Json<CashMovementAck>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:cash:write"),
    )
    .await?;

    let kind = MovementKind::from_str(req.kind.trim()).ok_or((
        StatusCode::UNPROCESSABLE_ENTITY,
        format!(
            "kind must be one of cash_deposit|cash_withdrawal|allocation|settlement|vault_out|vault_in, got {}",
            req.kind
        ),
    ))?;

    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;

    // The session must be open - cash cannot move against a closed shift.
    let session = sqlx::query(
        "SELECT s.id, s.status, t.id AS teller_id, t.txn_limit, t.drawer_account_id
           FROM cashier_sessions s
           JOIN tellers t ON t.id = s.teller_id
          WHERE s.id = $1 AND s.env_id = $2 FOR UPDATE",
    )
    .bind(req.session_id)
    .bind(a.env_id())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?
    .ok_or((StatusCode::NOT_FOUND, "cashier session not found".into()))?;

    let session_status: String = session.get("status");
    if session_status != "open" {
        return Err((
            StatusCode::CONFLICT,
            format!("session is '{session_status}' - cash cannot move"),
        ));
    }

    // Current drawer cash from this session's recorded movements.
    let movements = load_session_movements(&mut tx, a.env_id(), req.session_id).await?;
    let drawer_cash = domain::expected_cash(&movements);
    let txn_limit: Decimal = session.get("txn_limit");

    domain::check_movement(kind, req.amount, drawer_cash, txn_limit)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;

    let drawer_account: Option<Uuid> = session.get("drawer_account_id");
    let Some(drawer_account) = drawer_account else {
        return Err((
            StatusCode::CONFLICT,
            "teller has no drawer account - set drawer_account_id first".into(),
        ));
    };
    let denomination = req
        .denomination
        .clone()
        .unwrap_or_else(|| state.config.default_denomination.clone());

    // Direction: cash arriving is a WITHDRAWAL from the counterparty into
    // the drawer; cash leaving is a WITHDRAWAL from the drawer out.
    let (debit_account, credit_account) = if kind.increases_drawer() {
        (req.counterparty_account_id, drawer_account)
    } else {
        (drawer_account, req.counterparty_account_id)
    };

    let reference = req
        .reference
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let idem = format!("branch:{}:{}:{}", req.session_id, kind.as_str(), reference);
    let posting_id = post_to_ledger(
        &state,
        &format!("branch-{}-{}", req.session_id, reference),
        &idem,
        "WITHDRAWAL",
        debit_account,
        credit_account,
        req.amount,
        &denomination,
        req.description.as_deref().unwrap_or(kind.as_str()),
    )
    .await?;

    let row = sqlx::query(
        r#"INSERT INTO cash_transactions
             (env_id, session_id, kind, amount, denomination, ledger_posting_id,
              idempotency_key, counterparty_account_id, description, created_by)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
           ON CONFLICT (env_id, idempotency_key) DO NOTHING
           RETURNING id"#,
    )
    .bind(a.env_id())
    .bind(req.session_id)
    .bind(kind.as_str())
    .bind(req.amount)
    .bind(&denomination)
    .bind(posting_id)
    .bind(&idem)
    .bind(req.counterparty_account_id)
    .bind(req.description.as_deref())
    .bind(a.subject())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            "this movement has already been recorded".into(),
        ));
    };
    let txn_id: Uuid = row.get("id");
    tx.commit().await.map_err(crate::errors::err_db)?;

    let event = match kind {
        MovementKind::CashDeposit | MovementKind::CashWithdrawal => "bank8:branch:cash:settled",
        MovementKind::Allocation => "bank8:branch:cash:allocated",
        MovementKind::Settlement => "bank8:branch:cash:settled",
        MovementKind::VaultOut | MovementKind::VaultIn => "bank8:branch:vault:transferred",
    };
    emit_event(
        &state,
        a.env_id(),
        event,
        serde_json::json!({
            "transaction_id": txn_id,
            "session_id": req.session_id,
            "kind": kind.as_str(),
            "amount": req.amount.to_string(),
            "posting_id": posting_id,
        }),
    )
    .await;

    let signed = if kind.increases_drawer() {
        drawer_cash + req.amount
    } else {
        drawer_cash - req.amount
    };
    Ok(Json(CashMovementAck {
        transaction_id: txn_id,
        session_id: req.session_id,
        kind: kind.as_str().to_string(),
        amount: req.amount,
        ledger_posting_id: posting_id,
        expected_cash_after: signed,
    }))
}

/// Submit one posting instruction to the ledger's public API.
///
/// The call presents this service's workload CERTIFICATE in the TLS
/// handshake (CERTFREE-4V) - no bearer token is carried or forwarded. A
/// ledger refusal surfaces with the ledger's own status and body.
async fn post_to_ledger(
    state: &AppState,
    batch_id: &str,
    idempotency_key: &str,
    instruction_type: &str,
    debit_account: Uuid,
    credit_account: Uuid,
    amount: Decimal,
    denomination: &str,
    description: &str,
) -> Result<Uuid, (StatusCode, String)> {
    let Some(http) = state.config.ledger_http.as_ref() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "branch ledger transport unavailable - workload certificate not minted".into(),
        ));
    };

    let body = serde_json::json!({
        "batch_id": batch_id,
        "idempotency_key": idempotency_key,
        "dry_run": false,
        "instructions": [{
            "instruction_type": instruction_type,
            "debit_account": debit_account,
            "credit_account": credit_account,
            "amount": amount.to_string(),
            "denomination": denomination,
            "description": description,
        }],
    });

    let url = format!(
        "{}/v1/postings",
        state.config.sentin8_ledger_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("ledger reachable? {e}")))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("ledger rejected posting: {status} {text}"),
        ));
    }
    let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            format!("ledger response unparsable: {e}"),
        )
    })?;
    parsed
        .get("id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or((
            StatusCode::BAD_GATEWAY,
            "ledger response carried no posting id".into(),
        ))
}

// ── Vault transfers ───────────────────────────────────────────────────────

/// A vault transfer.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultTransferResponse {
    pub id: Uuid,
    pub kind: String,
    pub amount: Decimal,
    pub denomination: String,
    pub status: String,
    pub out_posting_id: Option<Uuid>,
    pub in_posting_id: Option<Uuid>,
}

/// Create a vault transfer.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateVaultTransferRequest {
    pub source_vault_id: Uuid,
    pub destination_vault_id: Option<Uuid>,
    pub external_reference: Option<String>,
    pub amount: Decimal,
    #[serde(default)]
    pub denomination: Option<String>,
    /// Ledger account holding the funds while in transit (a suspense
    /// account). Required so an unpaid transfer is a visible position rather
    /// than a gap.
    pub suspense_account_id: Uuid,
    /// The source vault's ledger account.
    pub source_account_id: Uuid,
}

/// `POST /v1/vault/transfers` - move cash into transit.
///
/// The funds leave the source immediately (a `WITHDRAWAL` into suspense) and
/// land at the destination only on receipt, so the in-transit window is a
/// real, aged position.
#[utoipa::path(
    post,
    path = "/v1/vault/transfers",
    request_body = CreateVaultTransferRequest,
    responses(
        (status = 200, body = VaultTransferResponse),
        (status = 404, description = "Vault not found"),
        (status = 422, description = "Non-positive amount, or missing destination"),
        (status = 502, description = "Ledger refused the posting"),
    ),
    security(("bank8:branch:vault:write" = [])),
    tag = "branch",
)]
pub async fn create_vault_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateVaultTransferRequest>,
) -> Result<Json<VaultTransferResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:vault:write"),
    )
    .await?;

    if req.amount <= Decimal::ZERO {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "amount must be positive".into(),
        ));
    }
    let kind = if req.destination_vault_id.is_some() {
        "internal"
    } else {
        "external"
    };
    if kind == "external" && req.external_reference.is_none() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "an external transfer needs an external_reference".into(),
        ));
    }
    let denomination = req
        .denomination
        .clone()
        .unwrap_or_else(|| state.config.default_denomination.clone());

    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;

    let vault: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM vaults WHERE id = $1 AND env_id = $2")
            .bind(req.source_vault_id)
            .bind(a.env_id())
            .fetch_optional(&mut *tx)
            .await
            .map_err(crate::errors::err_db)?;
    if vault.is_none() {
        return Err((StatusCode::NOT_FOUND, "source vault not found".into()));
    }

    // Out of the source, into suspense.
    let reference = req
        .external_reference
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let out_posting_id = post_to_ledger(
        &state,
        &format!("branch-cit-out-{reference}"),
        &format!("branch:cit:{reference}:out"),
        "WITHDRAWAL",
        req.source_account_id,
        req.suspense_account_id,
        req.amount,
        &denomination,
        "vault transfer in transit",
    )
    .await?;

    let row = sqlx::query(
        r#"INSERT INTO vault_transfers
             (env_id, kind, source_vault_id, destination_vault_id,
              external_reference, amount, denomination, status, out_posting_id)
           VALUES ($1,$2,$3,$4,$5,$6,$7,'in_transit',$8)
           RETURNING id, kind, amount, denomination, status,
                     out_posting_id, in_posting_id"#,
    )
    .bind(a.env_id())
    .bind(kind)
    .bind(req.source_vault_id)
    .bind(req.destination_vault_id)
    .bind(req.external_reference.as_deref())
    .bind(req.amount)
    .bind(&denomination)
    .bind(out_posting_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let transfer_id: Uuid = row.get("id");

    sqlx::query(
        r#"INSERT INTO cash_in_transit
             (env_id, vault_transfer_id, amount, denomination, suspense_posting_id)
           VALUES ($1,$2,$3,$4,$5)"#,
    )
    .bind(a.env_id())
    .bind(transfer_id)
    .bind(req.amount)
    .bind(&denomination)
    .bind(out_posting_id)
    .execute(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;

    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:branch:vault:transferred",
        serde_json::json!({
            "transfer_id": transfer_id,
            "kind": kind,
            "amount": req.amount.to_string(),
            "status": "in_transit",
        }),
    )
    .await;

    Ok(Json(VaultTransferResponse {
        id: transfer_id,
        kind: row.get("kind"),
        amount: row.get("amount"),
        denomination: row.get("denomination"),
        status: row.get("status"),
        out_posting_id: row.get("out_posting_id"),
        in_posting_id: row.get("in_posting_id"),
    }))
}

/// `POST /v1/vault/transfers/{id}/receive` - land the funds.
#[utoipa::path(
    post,
    path = "/v1/vault/transfers/{id}/receive",
    params(("id" = Uuid, Path, description = "Vault transfer id")),
    responses(
        (status = 200, body = VaultTransferResponse),
        (status = 404, description = "Transfer not found"),
        (status = 409, description = "Transfer is not in transit"),
    ),
    security(("bank8:branch:vault:write" = [])),
    tag = "branch",
)]
pub async fn receive_vault_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(transfer_id): Path<Uuid>,
    Json(req): Json<ReceiveTransferRequest>,
) -> Result<Json<VaultTransferResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:vault:write"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;

    let transfer = sqlx::query(
        r#"SELECT id, status, amount, denomination, out_posting_id
             FROM vault_transfers WHERE id = $1 AND env_id = $2 FOR UPDATE"#,
    )
    .bind(transfer_id)
    .bind(a.env_id())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?
    .ok_or((StatusCode::NOT_FOUND, "vault transfer not found".into()))?;

    let status = TransferStatus::from_str(&transfer.get::<String, _>("status"))
        .unwrap_or(TransferStatus::InTransit);
    if !domain::can_transition(status, TransferStatus::Received) {
        return Err((
            StatusCode::CONFLICT,
            format!("transfer is '{}' and cannot be received", status.as_str()),
        ));
    }

    let amount: Decimal = transfer.get("amount");
    let denomination: String = transfer.get("denomination");
    let reference = transfer_id.to_string();

    // Out of suspense, into the destination.
    let in_posting_id = post_to_ledger(
        &state,
        &format!("branch-cit-in-{reference}"),
        &format!("branch:cit:{reference}:in"),
        "WITHDRAWAL",
        req.suspense_account_id,
        req.destination_account_id,
        amount,
        &denomination,
        "vault transfer received",
    )
    .await?;

    let row = sqlx::query(
        r#"UPDATE vault_transfers
              SET status = 'received', in_posting_id = $3,
                  received_at = now(), received_by = $4
            WHERE id = $1 AND env_id = $2 AND status = 'in_transit'
            RETURNING id, kind, amount, denomination, status,
                      out_posting_id, in_posting_id"#,
    )
    .bind(transfer_id)
    .bind(a.env_id())
    .bind(in_posting_id)
    .bind(a.subject())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            "transfer was received concurrently".into(),
        ));
    };

    sqlx::query(
        "UPDATE cash_in_transit SET received_at = now()
          WHERE env_id = $1 AND vault_transfer_id = $2 AND received_at IS NULL",
    )
    .bind(a.env_id())
    .bind(transfer_id)
    .execute(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;

    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:branch:vault:transferred",
        serde_json::json!({
            "transfer_id": transfer_id,
            "status": "received",
            "posting_id": in_posting_id,
        }),
    )
    .await;

    Ok(Json(VaultTransferResponse {
        id: transfer_id,
        kind: row.get("kind"),
        amount: row.get("amount"),
        denomination: row.get("denomination"),
        status: row.get("status"),
        out_posting_id: row.get("out_posting_id"),
        in_posting_id: row.get("in_posting_id"),
    }))
}

/// Receipt request - the destination and suspense accounts.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ReceiveTransferRequest {
    /// Ledger account holding the funds in transit.
    pub suspense_account_id: Uuid,
    /// Ledger account the funds land in.
    pub destination_account_id: Uuid,
}

// ── Read-only lists for the operator pages (SDUI tables) ──────────────────
//
// The Staff, Sessions, Vault and Denominations pages are read surfaces with
// no list endpoint behind them, so they rendered prose and no data. These are
// plain tenant-scoped reads through the SAME scopes the write paths already
// use - no new privilege, just the ability to see what is there.

/// A staff record (identity lives in Sentin8:Auth; this is the branch view).
#[derive(Debug, Serialize, ToSchema)]
pub struct StaffResponse {
    pub id: Uuid,
    pub office_id: Uuid,
    pub display_name: String,
    pub is_loan_officer: bool,
    pub status: String,
}

/// `GET /v1/staff` - list staff records.
#[utoipa::path(
    get,
    path = "/v1/staff",
    responses(
        (status = 200, body = [StaffResponse]),
        (status = 403, description = "Missing bank8:branch:staff:read scope"),
    ),
    security(("bank8:branch:staff:read" = [])),
    tag = "branch",
)]
pub async fn list_staff(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<StaffResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:staff:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(
        "SELECT id, office_id, display_name, is_loan_officer, status
           FROM staff WHERE env_id = $1 ORDER BY display_name LIMIT 500",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| StaffResponse {
                id: r.get("id"),
                office_id: r.get("office_id"),
                display_name: r.get("display_name"),
                is_loan_officer: r.get("is_loan_officer"),
                status: r.get("status"),
            })
            .collect(),
    ))
}

/// A cashier session (one open shift per teller).
#[derive(Debug, Serialize, ToSchema)]
pub struct CashierSessionResponse {
    pub id: Uuid,
    pub teller_id: Uuid,
    pub status: String,
    pub opened_at: chrono::DateTime<chrono::Utc>,
    pub closed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub expected_cash: Decimal,
    pub counted_cash: Option<Decimal>,
    pub variance: Option<Decimal>,
    pub variance_explained: bool,
}

/// `GET /v1/cashiers` - list cashier sessions, newest first.
///
/// The route was previously write-only (`POST /v1/cashiers/{teller}/open`),
/// so the Sessions page had nothing to read and an operator could not see a
/// shift that was left open.
#[utoipa::path(
    get,
    path = "/v1/cashiers",
    responses(
        (status = 200, body = [CashierSessionResponse]),
        (status = 403, description = "Missing bank8:branch:cashiers:read scope"),
    ),
    security(("bank8:branch:cashiers:read" = [])),
    tag = "branch",
)]
pub async fn list_cashier_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CashierSessionResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:cashiers:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(
        "SELECT id, teller_id, status, opened_at, closed_at,
                expected_cash, counted_cash, variance, variance_explained
           FROM cashier_sessions WHERE env_id = $1
          ORDER BY opened_at DESC LIMIT 500",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| CashierSessionResponse {
                id: r.get("id"),
                teller_id: r.get("teller_id"),
                status: r.get("status"),
                opened_at: r.get("opened_at"),
                closed_at: r.get("closed_at"),
                expected_cash: r.get("expected_cash"),
                counted_cash: r.get("counted_cash"),
                variance: r.get("variance"),
                variance_explained: r.get("variance_explained"),
            })
            .collect(),
    ))
}

/// A vault, and the ledger account that holds its cash.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultResponse {
    pub id: Uuid,
    pub office_id: Uuid,
    pub name: String,
    pub ledger_account_id: Uuid,
}

/// `GET /v1/vaults` - list vaults.
#[utoipa::path(
    get,
    path = "/v1/vaults",
    responses(
        (status = 200, body = [VaultResponse]),
        (status = 403, description = "Missing bank8:branch:vault:read scope"),
    ),
    security(("bank8:branch:vault:read" = [])),
    tag = "branch",
)]
pub async fn list_vaults(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<VaultResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:vault:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(
        "SELECT id, office_id, name, ledger_account_id
           FROM vaults WHERE env_id = $1 ORDER BY name LIMIT 500",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| VaultResponse {
                id: r.get("id"),
                office_id: r.get("office_id"),
                name: r.get("name"),
                ledger_account_id: r.get("ledger_account_id"),
            })
            .collect(),
    ))
}

/// A note or coin the drawer can hold.
#[derive(Debug, Serialize, ToSchema)]
pub struct DenominationResponse {
    pub id: Uuid,
    pub denomination: String,
    pub unit_value: Decimal,
    pub unit_kind: String,
}

/// `GET /v1/denominations` - list the note and coin catalogue.
#[utoipa::path(
    get,
    path = "/v1/denominations",
    responses(
        (status = 200, body = [DenominationResponse]),
        (status = 403, description = "Missing bank8:branch:cash:read scope"),
    ),
    security(("bank8:branch:cash:read" = [])),
    tag = "branch",
)]
pub async fn list_denominations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<DenominationResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:cash:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(
        "SELECT id, denomination, unit_value, unit_kind
           FROM denominations WHERE env_id = $1
          ORDER BY unit_kind, unit_value DESC LIMIT 500",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| DenominationResponse {
                id: r.get("id"),
                denomination: r.get("denomination"),
                unit_value: r.get("unit_value"),
                unit_kind: r.get("unit_kind"),
            })
            .collect(),
    ))
}

/// `GET /v1/vault/transfers` - list vault transfers, newest first.
///
/// The route was write-only (`POST /v1/vault/transfers`), so the Vault page
/// had nothing to read. Cash in transit is exactly the row an operator must
/// chase, and without a read it stayed invisible until it aged into a
/// reconciliation break.
#[utoipa::path(
    get,
    path = "/v1/vault/transfers",
    responses(
        (status = 200, body = [VaultTransferResponse]),
        (status = 403, description = "Missing bank8:branch:vault:read scope"),
    ),
    security(("bank8:branch:vault:read" = [])),
    tag = "branch",
)]
pub async fn list_vault_transfers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<VaultTransferResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:branch:vault:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(
        "SELECT id, kind, amount, denomination, status,
                out_posting_id, in_posting_id
           FROM vault_transfers WHERE env_id = $1
          ORDER BY created_at DESC LIMIT 500",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| VaultTransferResponse {
                id: r.get("id"),
                kind: r.get("kind"),
                amount: r.get("amount"),
                denomination: r.get("denomination"),
                status: r.get("status"),
                out_posting_id: r.get("out_posting_id"),
                in_posting_id: r.get("in_posting_id"),
            })
            .collect(),
    ))
}
