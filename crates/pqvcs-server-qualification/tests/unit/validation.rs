use pqvcs_server_qualification::evidence_gate::FreezeTree;
use pqvcs_server_qualification::validation::{
    ascii_text, check_digest, check_freeze, check_identity, freeze_ids_valid, lowercase_hex,
    nonzero_digest, same_freeze, valid_ident_segment, valid_identity, valid_object_id,
    valid_sha256, IncompleteReport,
};

#[derive(Debug, Default)]
struct MockReport {
    invalid_freeze_ids: Vec<String>,
    freeze_mismatches: Vec<String>,
    invalid_digests: Vec<String>,
    invalid_identities: Vec<String>,
}

impl IncompleteReport for MockReport {
    const MAX_IDENTITY_LEN: usize = 160;

    fn invalid_freeze_ids(&mut self) -> &mut Vec<String> {
        &mut self.invalid_freeze_ids
    }

    fn freeze_mismatches(&mut self) -> &mut Vec<String> {
        &mut self.freeze_mismatches
    }

    fn invalid_digests(&mut self) -> &mut Vec<String> {
        &mut self.invalid_digests
    }

    fn invalid_identities(&mut self) -> &mut Vec<String> {
        &mut self.invalid_identities
    }
}

#[test]
fn lowercase_hex_object_id_and_sha256_enforce_length_and_case() {
    let oid = "0123456789abcdef0123456789abcdef01234567";
    let oid_upper = "0123456789ABCDEF0123456789abcdef01234567";
    let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let sha_upper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeF";

    assert!(valid_object_id(oid));
    assert!(!valid_object_id(oid_upper));
    assert!(!valid_object_id(&oid[..39]));
    assert!(!valid_object_id(&format!("{oid}0")));
    assert!(!valid_object_id(""));

    assert!(valid_sha256(sha));
    assert!(!valid_sha256(sha_upper));
    assert!(!valid_sha256(&sha[..63]));
    assert!(!valid_sha256(&format!("{sha}0")));
    assert!(!lowercase_hex("abcdg", 5));
    assert!(lowercase_hex("09af", 4));
}

#[test]
fn valid_identity_respects_distinct_length_caps_and_charset() {
    for cap in [128usize, 160, 256] {
        let at_cap = "a".repeat(cap);
        let over_cap = "a".repeat(cap + 1);
        assert!(valid_identity(&at_cap, cap));
        assert!(!valid_identity(&over_cap, cap));
    }

    assert!(!valid_identity("", 128));
    assert!(valid_identity("release/bot_1:role-name@host.example", 128));
    assert!(!valid_identity("has\0null", 256));
    assert!(!valid_identity("has space", 160));
    assert!(!valid_identity("bad\\slash", 160));
    assert!(!valid_identity("non-ascii-é", 160));
}

#[test]
fn ascii_text_rejects_empty_control_and_non_ascii() {
    assert!(ascii_text("hello world ~!@#"));
    assert!(!ascii_text(""));
    assert!(!ascii_text("line\nbreak"));
    assert!(!ascii_text("null\0byte"));
    assert!(!ascii_text("café"));
}

#[test]
fn valid_ident_segment_checks_rust_identifier_rules() {
    assert!(valid_ident_segment("_leading_underscore_1"));
    assert!(valid_ident_segment("Alpha9"));
    assert!(!valid_ident_segment(""));
    assert!(!valid_ident_segment("9starts_with_digit"));
    assert!(!valid_ident_segment("has-hyphen"));
    assert!(!valid_ident_segment("a::b"));
}

#[test]
fn nonzero_digest_checks_slices_and_arrays() {
    let zero_48 = [0u8; 48];
    let mut nonzero_48 = [0u8; 48];
    nonzero_48[47] = 1;

    assert!(!nonzero_digest(&[]));
    assert!(!nonzero_digest(&zero_48));
    assert!(nonzero_digest(&nonzero_48));
}

#[test]
fn incomplete_report_helpers_route_failures_to_trait_accessors() {
    let good_oid = "a".repeat(40);
    let other_oid = "b".repeat(40);
    let bad_oid = "A".repeat(40);
    let good_sha = "c".repeat(64);

    let expected = FreezeTree {
        commit: &good_oid,
        tree: &good_oid,
    };
    let mismatched = FreezeTree {
        commit: &other_oid,
        tree: &good_oid,
    };
    let malformed = FreezeTree {
        commit: &bad_oid,
        tree: &good_oid,
    };

    assert!(freeze_ids_valid(expected));
    assert!(!freeze_ids_valid(malformed));
    assert!(same_freeze(expected, expected));
    assert!(!same_freeze(mismatched, expected));

    let mut report = MockReport::default();
    check_freeze(&mut report, "ok", expected, expected);
    check_freeze(&mut report, "mismatch", mismatched, expected);
    check_freeze(&mut report, "malformed", malformed, expected);
    check_digest(&mut report, "good_sha", &good_sha);
    check_digest(&mut report, "bad_sha", "not-a-sha");
    check_identity(&mut report, "good_id", "reviewer@example.org");
    check_identity(&mut report, "overlong_id", &"x".repeat(161));
    check_identity(&mut report, "nul_id", "bad\0id");

    assert_eq!(report.invalid_freeze_ids, vec!["malformed"]);
    assert_eq!(report.freeze_mismatches, vec!["mismatch", "malformed"]);
    assert_eq!(report.invalid_digests, vec!["bad_sha"]);
    assert_eq!(report.invalid_identities, vec!["overlong_id", "nul_id"]);
}
