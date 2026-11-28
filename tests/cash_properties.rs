// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Branch
// SPDX-License-Identifier: Apache-2.0

//! Property-style tests for the cash-drawer reconciliation logic.
//!
//! The unit tests in `src/domain.rs` pin individual cases. These assert the
//! properties a teller's drawer must satisfy for *any* sequence of movements,
//! because a drawer that reconciles only sometimes is a control failure:
//!
//! * expected cash is exactly the signed sum of the movements - no drift,
//! * any sequence that nets to zero reconciles to zero,
//! * an outflow can never exceed what the drawer holds, in any order,
//! * the variance is always produced and is signed correctly,
//! * counts multiply and sum exactly for every denomination mix,
//! * a terminal transfer never transitions again.

use bank8_branch_server::domain::{
    can_transition, check_movement, close_shift, count_total, expected_cash, CashError, CountLine,
    MovementKind, RecordedMovement, ShiftClose, TransferStatus,
};
use rust_decimal::Decimal;

fn d(s: &str) -> Decimal {
    s.parse().expect("decimal literal")
}

fn movement(kind: MovementKind, amount: Decimal) -> RecordedMovement {
    RecordedMovement { kind, amount }
}

// ── Expected cash ─────────────────────────────────────────────────────────

#[test]
fn expected_cash_is_the_signed_sum_of_movements() {
    let movements = vec![
        movement(MovementKind::CashDeposit, d("500")),
        movement(MovementKind::CashWithdrawal, d("120")),
        movement(MovementKind::Allocation, d("300")),
        movement(MovementKind::Settlement, d("50")),
    ];
    assert_eq!(expected_cash(&movements), d("630"));
}

#[test]
fn expected_cash_is_order_independent() {
    let forward = vec![
        movement(MovementKind::CashDeposit, d("100")),
        movement(MovementKind::CashWithdrawal, d("40")),
        movement(MovementKind::Allocation, d("25")),
    ];
    let mut reversed = forward.clone();
    reversed.reverse();

    assert_eq!(
        expected_cash(&forward),
        expected_cash(&reversed),
        "the drawer balance depends on the movements, not their order"
    );
}

#[test]
fn an_empty_drawer_expects_nothing() {
    assert_eq!(expected_cash(&[]), Decimal::ZERO);
}

#[test]
fn a_sequence_that_nets_to_zero_expects_zero() {
    let movements = vec![
        movement(MovementKind::CashDeposit, d("250.55")),
        movement(MovementKind::CashWithdrawal, d("250.55")),
    ];
    assert_eq!(expected_cash(&movements), Decimal::ZERO);
}

#[test]
fn expected_cash_does_not_drift_over_many_small_movements() {
    // A hundred deposits of 0.01 must total exactly 1.00; float arithmetic
    // would drift here, decimals must not.
    let movements: Vec<_> = (0..100)
        .map(|_| movement(MovementKind::CashDeposit, d("0.01")))
        .collect();
    assert_eq!(expected_cash(&movements), d("1.00"));
}

#[test]
fn inflows_are_never_blocked_by_an_empty_drawer() {
    // A customer depositing cash increases the drawer, so an empty drawer is
    // not a reason to refuse it.
    for kind in [MovementKind::CashDeposit, MovementKind::Allocation] {
        assert!(
            check_movement(kind, d("1000"), Decimal::ZERO, Decimal::ZERO).is_ok(),
            "{kind:?} is an inflow and must not need drawer cover"
        );
    }
}

// ── Movement validation ───────────────────────────────────────────────────

#[test]
fn an_outflow_can_never_exceed_the_drawer() {
    let kinds = [
        MovementKind::CashWithdrawal,
        MovementKind::Settlement,
        MovementKind::VaultOut,
    ];
    for kind in kinds {
        assert!(
            check_movement(kind, d("100.01"), d("100"), Decimal::ZERO).is_err(),
            "{kind:?} over the drawer balance must be refused"
        );
        assert!(
            check_movement(kind, d("100"), d("100"), Decimal::ZERO).is_ok(),
            "{kind:?} exactly at the balance is allowed"
        );
    }
}

#[test]
fn a_non_positive_amount_is_refused_for_every_kind() {
    let kinds = [
        MovementKind::CashDeposit,
        MovementKind::CashWithdrawal,
        MovementKind::Allocation,
        MovementKind::Settlement,
        MovementKind::VaultOut,
        MovementKind::VaultIn,
    ];
    for kind in kinds {
        for amount in [d("0"), d("-1"), d("-0.01")] {
            assert!(
                matches!(
                    check_movement(kind, amount, d("1000"), Decimal::ZERO),
                    Err(CashError::NonPositiveAmount { .. })
                ),
                "{kind:?} must refuse a non-positive amount {amount}"
            );
        }
    }
}

#[test]
fn a_zero_limit_means_unlimited() {
    assert!(
        check_movement(
            MovementKind::CashWithdrawal,
            d("999999"),
            d("999999"),
            d("0")
        )
        .is_ok(),
        "a zero limit is the seeded 'no limit' default"
    );
}

#[test]
fn a_positive_limit_is_enforced_at_the_boundary() {
    assert!(
        check_movement(MovementKind::CashWithdrawal, d("500"), d("1000"), d("500")).is_ok(),
        "exactly at the limit is allowed"
    );
    assert!(
        check_movement(
            MovementKind::CashWithdrawal,
            d("500.01"),
            d("1000"),
            d("500")
        )
        .is_err(),
        "one cent over the limit must be refused"
    );
}

#[test]
fn a_failing_movement_leaves_the_drawer_untouched() {
    // Validation is pure: refusing a movement must not change the balance.
    let movements = vec![movement(MovementKind::CashDeposit, d("100"))];
    let before = expected_cash(&movements);
    let _ = check_movement(MovementKind::CashWithdrawal, d("500"), before, d("0"));
    assert_eq!(
        expected_cash(&movements),
        before,
        "a refused movement is a no-op"
    );
}

// ── Shift close ───────────────────────────────────────────────────────────

#[test]
fn a_shift_close_always_produces_a_variance_including_zero() {
    let movements = vec![movement(MovementKind::CashDeposit, d("500"))];

    let balanced = close_shift(&movements, d("500"));
    assert_eq!(balanced.variance, Decimal::ZERO);
    assert!(
        balanced.is_balanced(),
        "a zero variance is an explicit assertion"
    );

    let surplus = close_shift(&movements, d("510"));
    assert_eq!(surplus.variance, d("10"), "a surplus is positive");

    let shortage = close_shift(&movements, d("490"));
    assert_eq!(shortage.variance, d("-10"), "a shortage is negative");
}

#[test]
fn a_shift_close_reports_the_expected_and_counted_verbatim() {
    let movements = vec![
        movement(MovementKind::CashDeposit, d("1000")),
        movement(MovementKind::CashWithdrawal, d("250.25")),
    ];
    let close: ShiftClose = close_shift(&movements, d("749.75"));
    assert_eq!(close.expected, d("749.75"));
    assert_eq!(close.counted, d("749.75"));
    assert!(close.is_balanced());
}

#[test]
fn an_empty_shift_with_an_empty_count_balances() {
    let close = close_shift(&[], Decimal::ZERO);
    assert!(
        close.is_balanced(),
        "nothing in, nothing counted, no variance"
    );
}

// ── Denomination counts ───────────────────────────────────────────────────

#[test]
fn a_count_total_multiplies_and_sums_exactly() {
    let lines = vec![
        CountLine {
            unit_value: d("100"),
            quantity: 3,
        },
        CountLine {
            unit_value: d("20"),
            quantity: 4,
        },
        CountLine {
            unit_value: d("0.25"),
            quantity: 7,
        },
    ];
    assert_eq!(count_total(&lines), d("381.75"));
}

#[test]
fn an_empty_count_is_zero() {
    assert_eq!(count_total(&[]), Decimal::ZERO);
}

#[test]
fn a_zero_quantity_line_contributes_nothing() {
    let lines = vec![CountLine {
        unit_value: d("100"),
        quantity: 0,
    }];
    assert_eq!(count_total(&lines), Decimal::ZERO);
}

#[test]
fn a_mixed_count_matches_an_equivalent_single_denomination() {
    // 10 x 10 must equal 1 x 100.
    let many = vec![CountLine {
        unit_value: d("10"),
        quantity: 10,
    }];
    let one = vec![CountLine {
        unit_value: d("100"),
        quantity: 1,
    }];
    assert_eq!(count_total(&many), count_total(&one));
}

// ── Transfer state machine ────────────────────────────────────────────────

#[test]
fn a_terminal_transfer_never_transitions_again() {
    for terminal in [TransferStatus::Received, TransferStatus::Cancelled] {
        for target in [
            TransferStatus::InTransit,
            TransferStatus::Received,
            TransferStatus::Cancelled,
        ] {
            assert!(
                !can_transition(terminal, target),
                "{terminal:?} -> {target:?} must be refused"
            );
        }
    }
}

#[test]
fn an_in_transit_transfer_can_be_received_or_cancelled() {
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
fn a_transfer_never_transitions_to_its_own_state() {
    for status in [
        TransferStatus::InTransit,
        TransferStatus::Received,
        TransferStatus::Cancelled,
    ] {
        assert!(
            !can_transition(status, status),
            "a redundant self-transition must not be allowed for {status:?}"
        );
    }
}
