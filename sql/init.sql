-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
-- SPDX-License-Identifier: Apache-2.0

-- Bank8:Branch - the service's own schema `branch` (schema-per-service):
-- domain tables + branch.outbox / branch.audit_journal producer tables, all
-- FORCE-RLS env-scoped, per services/branch/DESIGN.md §3.
-- No FKs or joins into ledger.* - drawer, vault and in-transit cash are
-- ledger positions, and every cash movement posts through the ledger's
-- PUBLIC posting API (DESIGN.md §8 invariant).

CREATE SCHEMA IF NOT EXISTS branch;

-- ── Organisation ─────────────────────────────────────────────────────────

-- A governed office tree. `hierarchy` is a dot-path (e.g. `.0001.0007.`)
-- so a subtree is an indexed prefix scan rather than a recursive walk.
CREATE TABLE IF NOT EXISTS branch.offices (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id      UUID NOT NULL,
    code        TEXT NOT NULL,
    name        TEXT NOT NULL,
    hierarchy   TEXT NOT NULL,
    parent_id   UUID REFERENCES branch.offices(id),
    active      BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, code)
);
CREATE INDEX IF NOT EXISTS idx_branch_offices_env ON branch.offices (env_id);
CREATE INDEX IF NOT EXISTS idx_branch_offices_hierarchy
    ON branch.offices (env_id, hierarchy);

-- Staff bound to one office. A business record only - identity and sign-in
-- stay with Sentin8:Auth, so no credential material exists here.
CREATE TABLE IF NOT EXISTS branch.staff (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id       UUID NOT NULL,
    office_id    UUID NOT NULL REFERENCES branch.offices(id),
    display_name TEXT NOT NULL,
    -- Sentin8:Auth user linkage, nullable: staff often exist before first
    -- sign-in (onboarding, back-office records).
    sentin8_auth_user_id UUID,
    is_loan_officer BOOLEAN NOT NULL DEFAULT false,
    status       TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'inactive')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_branch_staff_env ON branch.staff (env_id, office_id);

-- A cash-handling position with limits enforced BEFORE a posting, not
-- reported afterwards.
CREATE TABLE IF NOT EXISTS branch.tellers (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id        UUID NOT NULL,
    office_id     UUID NOT NULL REFERENCES branch.offices(id),
    name          TEXT NOT NULL,
    -- Ledger account representing this drawer's cash position.
    drawer_account_id UUID,
    txn_limit     NUMERIC(28,10) NOT NULL DEFAULT 0,
    shift_limit   NUMERIC(28,10) NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'inactive')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, office_id, name)
);
CREATE INDEX IF NOT EXISTS idx_branch_tellers_env ON branch.tellers (env_id, office_id);

-- ── Cash sessions ────────────────────────────────────────────────────────

-- One open session per teller at a time (partial unique index below). A
-- close records the counted figure; the variance is stored, never adjusted
-- away (BUSINESS.md §3).
CREATE TABLE IF NOT EXISTS branch.cashier_sessions (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id        UUID NOT NULL,
    teller_id     UUID NOT NULL REFERENCES branch.tellers(id),
    status        TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'closed')),
    opened_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    opened_by     TEXT,
    closed_at     TIMESTAMPTZ,
    closed_by     TEXT,
    expected_cash NUMERIC(28,10),
    counted_cash  NUMERIC(28,10),
    variance      NUMERIC(28,10),
    variance_explained BOOLEAN NOT NULL DEFAULT false
);
-- A teller cannot have two open sessions - the shift model depends on it.
CREATE UNIQUE INDEX IF NOT EXISTS idx_branch_one_open_session
    ON branch.cashier_sessions (teller_id) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_branch_sessions_env
    ON branch.cashier_sessions (env_id, opened_at DESC);

-- ── Money movements ──────────────────────────────────────────────────────

-- Every cash movement with its ledger posting id. Cash cannot move without
-- a posting, so this column is mandatory (DESIGN.md §8 rule 2).
CREATE TABLE IF NOT EXISTS branch.cash_transactions (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id            UUID NOT NULL,
    session_id        UUID NOT NULL REFERENCES branch.cashier_sessions(id),
    -- cash_deposit | cash_withdrawal | allocation | settlement |
    -- vault_out | vault_in
    kind              TEXT NOT NULL,
    amount            NUMERIC(28,10) NOT NULL,
    denomination      TEXT NOT NULL,
    ledger_posting_id UUID NOT NULL,
    -- Deterministic: branch:{session}:{kind}:{sequence}.
    idempotency_key   TEXT NOT NULL,
    counterparty_account_id UUID,
    description       TEXT,
    created_by        TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_branch_txns_session
    ON branch.cash_transactions (env_id, session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_branch_txns_posting
    ON branch.cash_transactions (ledger_posting_id);

-- ── Denominations ────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS branch.denominations (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id       UUID NOT NULL,
    denomination TEXT NOT NULL,
    unit_value   NUMERIC(28,10) NOT NULL,
    unit_kind    TEXT NOT NULL DEFAULT 'note'
        CHECK (unit_kind IN ('note', 'coin')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, denomination, unit_value)
);
CREATE INDEX IF NOT EXISTS idx_branch_denominations_env
    ON branch.denominations (env_id, denomination);

-- A physical count per session. One row per (session, denomination, unit),
-- immutable once the session closes.
CREATE TABLE IF NOT EXISTS branch.denomination_counts (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id        UUID NOT NULL,
    session_id    UUID NOT NULL REFERENCES branch.cashier_sessions(id),
    denomination  TEXT NOT NULL,
    unit_value    NUMERIC(28,10) NOT NULL,
    quantity      INT NOT NULL CHECK (quantity >= 0),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_branch_counts_session
    ON branch.denomination_counts (env_id, session_id);

-- ── Vault and cash in transit ────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS branch.vaults (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id      UUID NOT NULL,
    office_id   UUID NOT NULL REFERENCES branch.offices(id),
    name        TEXT NOT NULL,
    -- Ledger account representing this vault's cash position.
    ledger_account_id UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, office_id, name)
);
CREATE INDEX IF NOT EXISTS idx_branch_vaults_env ON branch.vaults (env_id, office_id);

-- A vault-to-vault or vault-to-logistics movement. Funds land only on
-- receipt, so an unreceived transfer stays visible and aged.
CREATE TABLE IF NOT EXISTS branch.vault_transfers (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('internal', 'external')),
    source_vault_id     UUID NOT NULL REFERENCES branch.vaults(id),
    destination_vault_id UUID REFERENCES branch.vaults(id),
    external_reference  TEXT,
    amount              NUMERIC(28,10) NOT NULL,
    denomination        TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'in_transit'
        CHECK (status IN ('in_transit', 'received', 'cancelled')),
    out_posting_id      UUID,
    in_posting_id       UUID,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    received_at         TIMESTAMPTZ,
    received_by         TEXT
);
CREATE INDEX IF NOT EXISTS idx_branch_vault_transfers_env
    ON branch.vault_transfers (env_id, status, created_at);

CREATE TABLE IF NOT EXISTS branch.cash_in_transit (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id             UUID NOT NULL,
    vault_transfer_id  UUID NOT NULL REFERENCES branch.vault_transfers(id),
    amount             NUMERIC(28,10) NOT NULL,
    denomination       TEXT NOT NULL,
    in_transit_since   TIMESTAMPTZ NOT NULL DEFAULT now(),
    received_at        TIMESTAMPTZ,
    -- The suspense posting that parked the funds until receipt.
    suspense_posting_id UUID
);
CREATE INDEX IF NOT EXISTS idx_branch_cit_env
    ON branch.cash_in_transit (env_id, received_at);

-- ── Env-scoped RLS (every table) ─────────────────────────────────────────
DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'offices','staff','tellers','cashier_sessions','cash_transactions',
        'denominations','denomination_counts','vaults','vault_transfers',
        'cash_in_transit'
    ] LOOP
        EXECUTE format('ALTER TABLE branch.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE branch.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I_dml ON branch.%I', t, t);
        EXECUTE format(
            'CREATE POLICY %I_dml ON branch.%I USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id()) WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id())',
            t, t
        );
    END LOOP;
END $$;

-- ── Producer tables (DBX §6.7 outbox, §6.8 audit journal) ───────────────

CREATE TABLE IF NOT EXISTS branch.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    aggregate_type  TEXT,
    aggregate_id    TEXT,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_branch_outbox_unrelayed
    ON branch.outbox (created_at) WHERE relayed = false;
ALTER TABLE branch.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE branch.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON branch.outbox;
CREATE POLICY outbox_select ON branch.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON branch.outbox;
CREATE POLICY outbox_insert ON branch.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON branch.outbox;
CREATE POLICY outbox_update ON branch.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE OR REPLACE FUNCTION branch.branch_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('branch_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS branch_outbox_notify_trigger ON branch.outbox;
CREATE TRIGGER branch_outbox_notify_trigger
    AFTER INSERT ON branch.outbox
    FOR EACH ROW
    EXECUTE FUNCTION branch.branch_notify_outbox();

CREATE TABLE IF NOT EXISTS branch.audit_journal (
    id              UUID PRIMARY KEY,
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_branch_audit_journal_unpushed
    ON branch.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE branch.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE branch.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON branch.audit_journal;
CREATE POLICY audit_journal_dml ON branch.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ── Per-service role grants + search_path (F1 - §4.3e) ──────────────────
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_branch_service') THEN
        ALTER ROLE bank8_branch_service SET search_path = branch, public;
        GRANT USAGE ON SCHEMA branch TO bank8_branch_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA branch TO bank8_branch_service;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA branch TO bank8_branch_service;
    END IF;
END $$;
