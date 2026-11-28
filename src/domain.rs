// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Pure branch logic - hierarchy paths, shift arithmetic, variance, and
//! denomination counts.
//!
//! The load-bearing property is that **expected cash is computed from
//! recorded movements, never from a client-supplied total**. Everything
//! here is pure so that property can be tested exhaustively: a shift can be
//! reconstructed, a variance is a real number, and a count always totals to
//! a physical figure.

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

/// A recorded cash movement, as summarised for shift arithmetic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedMovement {
    pub kind: MovementKind,
    pub amount: Decimal,
}

/// How a movement affects the drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MovementKind {
    /// Cash comes INTO the drawer from a customer (deposit).
    CashDeposit,
    /// Cash comes INTO the drawer from the vault (float).
    Allocation,
    /// Cash LEAVES the drawer to a customer (withdrawal).
    CashWithdrawal,
    /// Cash LEAVES the drawer back to the vault (settlement).
    Settlement,
    /// Cash LEAVES the drawer into transit.
    VaultOut,
    /// Cash comes INTO the drawer from transit.
    VaultIn,
}

impl MovementKind {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "cash_deposit" => Some(Self::CashDeposit),
            "allocation" => Some(Self::Allocation),
            "cash_withdrawal" => Some(Self::CashWithdrawal),
            "settlement" => Some(Self::Settlement),
            "vault_out" => Some(Self::VaultOut),
            "vault_in" => Some(Self::VaultIn),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CashDeposit => "cash_deposit",
            Self::Allocation => "allocation",
            Self::CashWithdrawal => "cash_withdrawal",
            Self::Settlement => "settlement",
            Self::VaultOut => "vault_out",
            Self::VaultIn => "vault_in",
        }
    }

    /// Whether the movement increases the drawer's cash.
    pub fn increases_drawer(&self) -> bool {
        matches!(self, Self::CashDeposit | Self::Allocation | Self::VaultIn)
    }
}

/// Why a cash movement was refused. Every variant is a refusal BEFORE any
/// posting, so a limit breach never creates money state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CashError {
    /// The movement would push the drawer past the per-transaction limit.
    ExceedsTxnLimit { amount: Decimal, limit: Decimal },
    /// The drawer does not hold enough cash to make this movement.
    InsufficientDrawerCash {
        requested: Decimal,
        available: Decimal,
    },
    /// The amount was not positive.
    NonPositiveAmount { amount: Decimal },
}

impl std::fmt::Display for CashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExceedsTxnLimit { amount, limit } => {
                write!(
                    f,
                    "amount {amount} exceeds the per-transaction limit {limit}"
                )
            }
            Self::InsufficientDrawerCash {
                requested,
                available,
            } => {
                write!(f, "drawer holds {available}, cannot move {requested}")
            }
            Self::NonPositiveAmount { amount } => {
                write!(f, "amount must be positive, got {amount}")
            }
        }
    }
}

impl std::error::Error for CashError {}

/// Expected cash in a drawer given the movements recorded in the session.
pub fn expected_cash(movements: &[RecordedMovement]) -> Decimal {
    movements.iter().fold(Decimal::ZERO, |acc, m| {
        if m.kind.increases_drawer() {
            acc + m.amount
        } else {
            acc - m.amount
        }
    })
}

/// Validate one cash movement against the drawer's current cash and the
/// teller's per-transaction limit.
///
/// Checked before any posting, so authority is structural rather than
/// discovered afterwards (BUSINESS.md §3.1).
pub fn check_movement(
    kind: MovementKind,
    amount: Decimal,
    current_drawer_cash: Decimal,
    txn_limit: Decimal,
) -> Result<(), CashError> {
    if amount <= Decimal::ZERO {
        return Err(CashError::NonPositiveAmount { amount });
    }
    // A limit of zero means "unlimited" - the common seeded default.
    if txn_limit > Decimal::ZERO && amount > txn_limit {
        return Err(CashError::ExceedsTxnLimit {
            amount,
            limit: txn_limit,
        });
    }
    if !kind.increases_drawer() && amount > current_drawer_cash {
        return Err(CashError::InsufficientDrawerCash {
            requested: amount,
            available: current_drawer_cash,
        });
    }
    Ok(())
}

/// A shift close: expected versus counted, with the variance preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftClose {
    pub expected: Decimal,
    pub counted: Decimal,
    /// `counted - expected`. Positive is a surplus, negative a shortage.
    pub variance: Decimal,
}

impl ShiftClose {
    pub fn is_balanced(&self) -> bool {
        self.variance == Decimal::ZERO
    }
}

/// Compute a shift close from the session's movements and the physical
/// count. The variance is always produced, including zero - a zero is an
/// explicit assertion that the drawer balanced.
pub fn close_shift(movements: &[RecordedMovement], counted: Decimal) -> ShiftClose {
    let expected = expected_cash(movements);
    ShiftClose {
        expected,
        counted,
        variance: counted - expected,
    }
}

/// One denomination count line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountLine {
    pub unit_value: Decimal,
    pub quantity: i32,
}

/// Total value of a physical count.
pub fn count_total(lines: &[CountLine]) -> Decimal {
    lines.iter().fold(Decimal::ZERO, |acc, l| {
        acc + l.unit_value * Decimal::from(l.quantity)
    })
}

/// A vault movement that lands only on receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    InTransit,
    Received,
    Cancelled,
}

impl TransferStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InTransit => "in_transit",
            Self::Received => "received",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "in_transit" => Some(Self::InTransit),
            "received" => Some(Self::Received),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Whether a transfer may transition to the requested status.
///
/// Funds land only on receipt, and a settled transfer is terminal - so a
/// received transfer cannot be received twice (which would double-credit)
/// and an in-transit transfer cannot be cancelled after receipt.
pub fn can_transition(from: TransferStatus, to: TransferStatus) -> bool {
    matches!(
        (from, to),
        (TransferStatus::InTransit, TransferStatus::Received)
            | (TransferStatus::InTransit, TransferStatus::Cancelled)
    )
}

/// Build a child office's hierarchy path from its parent's.
///
/// The dot-path makes a subtree query an indexed prefix scan. A root office
/// has no parent and starts its own path.
pub fn hierarchy_path(parent_hierarchy: Option<&str>, code: &str) -> String {
    let code = code.trim();
    match parent_hierarchy {
        Some(parent) if !parent.is_empty() => {
            let normalized = if parent.starts_with('.') {
                parent.to_string()
            } else {
                format!(".{parent}")
            };
            let with_trailing = if normalized.ends_with('.') {
                normalized
            } else {
                format!("{normalized}.")
            };
            format!("{with_trailing}{code}.")
        }
        _ => format!(".{code}."),
    }
}

/// The SQL prefix that selects `path`'s subtree (inclusive).
pub fn subtree_prefix(path: &str) -> String {
    if path.ends_with('.') {
        format!("{path}%")
    } else {
        format!("{path}.%")
    }
}

/// Whether `candidate` sits under `ancestor` in the hierarchy.
pub fn is_descendant(ancestor: &str, candidate: &str) -> bool {
    candidate.starts_with(ancestor) && candidate != ancestor
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> Decimal {
        s.parse().expect("valid decimal")
    }

    // ── Expected cash & variance ───────────────────────────────────────

    #[test]
    fn expected_cash_sums_increases_and_subtracts_decreases() {
        let movements = vec![
            RecordedMovement {
                kind: MovementKind::Allocation,
                amount: dec("500.00"),
            },
            RecordedMovement {
                kind: MovementKind::CashDeposit,
                amount: dec("200.00"),
            },
            RecordedMovement {
                kind: MovementKind::CashWithdrawal,
                amount: dec("150.00"),
            },
            RecordedMovement {
                kind: MovementKind::Settlement,
                amount: dec("100.00"),
            },
        ];
        // 500 + 200 - 150 - 100 = 450
        assert_eq!(expected_cash(&movements), dec("450.00"));
    }

    #[test]
    fn a_balanced_shift_has_zero_variance() {
        let movements = vec![RecordedMovement {
            kind: MovementKind::Allocation,
            amount: dec("1000.00"),
        }];
        let close = close_shift(&movements, dec("1000.00"));
        assert_eq!(close.variance, Decimal::ZERO);
        assert!(
            close.is_balanced(),
            "zero variance must be recorded, not implied"
        );
    }

    #[test]
    fn shortage_and_surplus_are_signed() {
        let movements = vec![RecordedMovement {
            kind: MovementKind::Allocation,
            amount: dec("1000.00"),
        }];
        let short = close_shift(&movements, dec("990.00"));
        assert_eq!(short.variance, dec("-10.00"), "shortage is negative");

        let over = close_shift(&movements, dec("1010.00"));
        assert_eq!(over.variance, dec("10.00"), "surplus is positive");
        assert!(!over.is_balanced());
    }

    #[test]
    fn expected_cash_ignores_nothing_and_is_reproducible() {
        // The same movements must always produce the same expectation - this
        // is what makes a shift auditable after the fact.
        let movements = vec![
            RecordedMovement {
                kind: MovementKind::CashDeposit,
                amount: dec("55.25"),
            },
            RecordedMovement {
                kind: MovementKind::VaultOut,
                amount: dec("5.25"),
            },
        ];
        assert_eq!(expected_cash(&movements), expected_cash(&movements.clone()));
        assert_eq!(expected_cash(&movements), dec("50.00"));
    }

    // ── Movement checks ────────────────────────────────────────────────

    #[test]
    fn rejects_non_positive_amounts() {
        for amount in [Decimal::ZERO, dec("-1.00")] {
            let err = check_movement(
                MovementKind::CashDeposit,
                amount,
                dec("100.00"),
                Decimal::ZERO,
            )
            .expect_err("must refuse");
            assert!(matches!(err, CashError::NonPositiveAmount { .. }));
        }
    }

    #[test]
    fn enforces_the_per_transaction_limit() {
        let err = check_movement(
            MovementKind::CashDeposit,
            dec("5000.00"),
            dec("0.00"),
            dec("1000.00"),
        )
        .expect_err("over limit");
        assert!(matches!(err, CashError::ExceedsTxnLimit { .. }));
    }

    #[test]
    fn zero_limit_means_unlimited() {
        assert!(check_movement(
            MovementKind::CashDeposit,
            dec("999999.00"),
            Decimal::ZERO,
            Decimal::ZERO
        )
        .is_ok());
    }

    #[test]
    fn cannot_withdraw_more_than_the_drawer_holds() {
        let err = check_movement(
            MovementKind::CashWithdrawal,
            dec("500.00"),
            dec("100.00"),
            Decimal::ZERO,
        )
        .expect_err("insufficient cash");
        assert!(matches!(err, CashError::InsufficientDrawerCash { .. }));
    }

    #[test]
    fn a_deposit_is_not_limited_by_drawer_cash() {
        // Cash arriving cannot be blocked by an empty drawer.
        assert!(check_movement(
            MovementKind::CashDeposit,
            dec("500.00"),
            Decimal::ZERO,
            Decimal::ZERO
        )
        .is_ok());
    }

    // ── Denomination counts ────────────────────────────────────────────

    #[test]
    fn count_totals_by_unit_value() {
        let lines = vec![
            CountLine {
                unit_value: dec("100.00"),
                quantity: 3,
            },
            CountLine {
                unit_value: dec("20.00"),
                quantity: 5,
            },
            CountLine {
                unit_value: dec("0.25"),
                quantity: 8,
            },
        ];
        // 300 + 100 + 2 = 402
        assert_eq!(count_total(&lines), dec("402.00"));
    }

    #[test]
    fn empty_count_is_zero() {
        assert_eq!(count_total(&[]), Decimal::ZERO);
    }

    // ── Transfers ──────────────────────────────────────────────────────

    #[test]
    fn in_transit_can_be_received_or_cancelled() {
        assert!(can_transition(
            TransferStatus::InTransit,
            TransferStatus::Received
        ));
        assert!(can_transition(
            TransferStatus::InTransit,
            TransferStatus::Cancelled
        ));
    }

    #[test]
    fn terminal_states_never_transition() {
        // Receiving twice would double-credit the destination.
        assert!(!can_transition(
            TransferStatus::Received,
            TransferStatus::Received
        ));
        assert!(!can_transition(
            TransferStatus::Received,
            TransferStatus::Cancelled
        ));
        assert!(!can_transition(
            TransferStatus::Cancelled,
            TransferStatus::Received
        ));
    }

    // ── Hierarchy ──────────────────────────────────────────────────────

    #[test]
    fn root_office_starts_its_own_path() {
        assert_eq!(hierarchy_path(None, "0001"), ".0001.");
    }

    #[test]
    fn child_appends_to_the_parent_path() {
        assert_eq!(hierarchy_path(Some(".0001."), "0007"), ".0001.0007.");
        // A parent stored without delimiters is normalised rather than
        // producing a malformed path.
        assert_eq!(hierarchy_path(Some("0001"), "0007"), ".0001.0007.");
    }

    #[test]
    fn subtree_prefix_enables_a_prefix_scan() {
        assert_eq!(subtree_prefix(".0001."), ".0001.%");
    }

    #[test]
    fn descendant_detection_requires_a_strict_prefix() {
        assert!(is_descendant(".0001.", ".0001.0007."));
        assert!(
            !is_descendant(".0001.", ".0001."),
            "an office is not its own descendant"
        );
        assert!(!is_descendant(".0001.", ".0002."));
        assert!(
            !is_descendant(".0001.", ".00011."),
            "prefix must not cross office codes"
        );
    }

    #[test]
    fn movement_kind_round_trips_and_classifies_direction() {
        for kind in [
            MovementKind::CashDeposit,
            MovementKind::Allocation,
            MovementKind::CashWithdrawal,
            MovementKind::Settlement,
            MovementKind::VaultOut,
            MovementKind::VaultIn,
        ] {
            assert_eq!(MovementKind::from_str(kind.as_str()), Some(kind));
        }
        assert!(MovementKind::CashDeposit.increases_drawer());
        assert!(MovementKind::Allocation.increases_drawer());
        assert!(!MovementKind::CashWithdrawal.increases_drawer());
        assert!(!MovementKind::Settlement.increases_drawer());
    }
}
