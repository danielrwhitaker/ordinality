//! Round trips of M2's formats (M2 design.md, "Correctness Properties").

use pqvcs_kernel_test_support::strategies;

use pqvcs_kernel::record::LocalOperationRecord;
use proptest::prelude::*;
use strategies::{history_record, stored_operation};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(256)))]

    // Feature: m2-local-daily-driver, Property 1: M2 formats round trip
    #[test]
    fn prop_1_m2_formats_round_trip(record in history_record(), op in stored_operation()) {
        let bytes = record.encode();
        prop_assert_eq!(&record.decode_same_type(&bytes).unwrap(), &record);

        // A Stored_Record of an Operation also gives its signed record back.
        let signed = op.to_signed::<LocalOperationRecord>().unwrap();
        prop_assert_eq!(&signed.payload, &op.payload);
        prop_assert_eq!(&signed.signature, &op.signature);
        prop_assert!(signed.decode_payload().is_ok());
    }
}
