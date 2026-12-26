use pqvcs_kernel_primitives::clock::{Clock, FixedClock, SystemClock};

#[test]
fn fixed_clock_reads_set_and_advanced_times() {
    let c = FixedClock::new(1_000);
    assert_eq!(c.now(), 1_000);
    c.advance(500);
    assert_eq!(c.now(), 1_500);
    c.set(7);
    assert_eq!(c.now(), 7);
    c.set(u64::MAX - 1);
    c.advance(10);
    assert_eq!(c.now(), u64::MAX);
}

#[test]
fn system_clock_is_after_2024() {
    // 2024-01-01T00:00:00Z in milliseconds.
    assert!(SystemClock.now() > 1_704_067_200_000);
}
