use pqvcs_server_admission::sealed_recovery::DenyRecoveryFacts;
use pqvcs_server_admission::sealed_recovery::{
    same_position_different_root, tuple_at_or_past, tuple_strictly_past,
};
use pqvcs_server_ops::group_boundary::Tuple;

fn tuple(count: u64, end: u64, fill: u8) -> Tuple {
    Tuple {
        count,
        end,
        root: vec![fill; 48],
    }
}

#[test]
fn deny_fact_constructors_pin_generation_shape() {
    assert_eq!(DenyRecoveryFacts::empty().acknowledged_generation, 0);
    let facts = DenyRecoveryFacts::reconciled(2, Some(tuple(2, 40, 1)));
    assert_eq!(facts.local_generation, 2);
    assert_eq!(facts.acknowledged_generation, 2);
    assert!(facts.greatest_anchor.is_some());
}

#[test]
fn tuple_order_helpers_do_not_treat_equal_marks_as_strictly_past() {
    let mark = tuple(2, 40, 1);
    assert!(!tuple_strictly_past(&mark, &mark));
    assert!(tuple_at_or_past(&mark, &mark));
    assert!(tuple_strictly_past(&tuple(3, 50, 2), &mark));
}

#[test]
fn same_position_different_root_detects_prefix_conflict() {
    assert!(same_position_different_root(
        &tuple(2, 40, 1),
        &tuple(2, 40, 2)
    ));
    assert!(!same_position_different_root(
        &tuple(2, 40, 1),
        &tuple(2, 41, 2)
    ));
}
