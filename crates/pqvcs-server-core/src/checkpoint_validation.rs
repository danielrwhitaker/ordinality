//! Shared crate-internal validation and checkpoint-qualification helpers for `pqvcs-server-core`.

use std::collections::BTreeMap;
use std::fmt;

pub(crate) fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn valid_sha256(value: &str) -> bool {
    lowercase_hex(value, 64)
}

pub(crate) fn valid_object_id(value: &str) -> bool {
    lowercase_hex(value, 40)
}

pub(crate) fn valid_bounded_text(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && !value.contains('\0')
}

pub(crate) fn valid_selector(value: &str, max_len: usize) -> bool {
    valid_bounded_text(value, max_len) && value.bytes().all(|byte| (33..=126).contains(&byte))
}

pub(crate) fn push_sha(errors: &mut Vec<String>, field: impl fmt::Display, value: &str) {
    if !valid_sha256(value) {
        errors.push(format!("{field}: invalid lowercase sha256 digest"));
    }
}

pub(crate) trait CheckpointCase: Copy + Ord {
    fn id(self) -> &'static str;
}

pub(crate) trait IncompleteCheckpoint {
    fn wrong_schema_version(&self) -> bool;
    fn missing_cases(&self) -> &[&'static str];
    fn duplicate_cases(&self) -> &[&'static str];
    fn mismatched_observations(&self) -> &[&'static str];
    fn invalid_facts(&self) -> &[String];

    fn missing_cases_mut(&mut self) -> &mut Vec<&'static str>;
    fn duplicate_cases_mut(&mut self) -> &mut Vec<&'static str>;
}

pub(crate) fn incomplete_any<T: IncompleteCheckpoint>(incomplete: &T) -> bool {
    incomplete.wrong_schema_version()
        || !incomplete.missing_cases().is_empty()
        || !incomplete.duplicate_cases().is_empty()
        || !incomplete.mismatched_observations().is_empty()
        || !incomplete.invalid_facts().is_empty()
}

pub(crate) fn fmt_incomplete<T: IncompleteCheckpoint>(
    f: &mut fmt::Formatter<'_>,
    code: &'static str,
    incomplete: &T,
) -> fmt::Result {
    write!(
        f,
        "{} missing={} duplicates={} mismatched={} invalid={} wrong_schema={}",
        code,
        incomplete.missing_cases().len(),
        incomplete.duplicate_cases().len(),
        incomplete.mismatched_observations().len(),
        incomplete.invalid_facts().len(),
        incomplete.wrong_schema_version(),
    )
}

pub(crate) fn push_invalid_fact<C: CheckpointCase>(
    invalid_facts: &mut Vec<String>,
    case: C,
    field: &'static str,
) {
    invalid_facts.push(format!("{}:{field}", case.id()));
}

pub(crate) fn collect_cases<C, F, R, I, V>(
    facts: &[F],
    all_cases: I,
    incomplete: &mut R,
    case_of: impl Fn(&F) -> C,
    mut validate: V,
) -> usize
where
    C: CheckpointCase,
    R: IncompleteCheckpoint,
    I: IntoIterator<Item = C>,
    V: FnMut(&F, &mut R),
{
    let mut seen = BTreeMap::new();
    for fact in facts {
        let case = case_of(fact);
        if seen.insert(case, ()).is_some() {
            incomplete.duplicate_cases_mut().push(case.id());
        }
        validate(fact, incomplete);
    }
    for case in all_cases {
        if !seen.contains_key(&case) {
            incomplete.missing_cases_mut().push(case.id());
        }
    }
    seen.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum MockCase {
        Alpha,
        Beta,
        Gamma,
    }

    impl CheckpointCase for MockCase {
        fn id(self) -> &'static str {
            match self {
                Self::Alpha => "alpha",
                Self::Beta => "beta",
                Self::Gamma => "gamma",
            }
        }
    }

    #[derive(Debug, Default)]
    struct MockIncomplete {
        wrong_schema_version: bool,
        missing_cases: Vec<&'static str>,
        duplicate_cases: Vec<&'static str>,
        mismatched_observations: Vec<&'static str>,
        invalid_facts: Vec<String>,
    }

    impl IncompleteCheckpoint for MockIncomplete {
        fn wrong_schema_version(&self) -> bool {
            self.wrong_schema_version
        }

        fn missing_cases(&self) -> &[&'static str] {
            &self.missing_cases
        }

        fn duplicate_cases(&self) -> &[&'static str] {
            &self.duplicate_cases
        }

        fn mismatched_observations(&self) -> &[&'static str] {
            &self.mismatched_observations
        }

        fn invalid_facts(&self) -> &[String] {
            &self.invalid_facts
        }

        fn missing_cases_mut(&mut self) -> &mut Vec<&'static str> {
            &mut self.missing_cases
        }

        fn duplicate_cases_mut(&mut self) -> &mut Vec<&'static str> {
            &mut self.duplicate_cases
        }
    }

    struct MockDisplay<'a>(&'static str, &'a MockIncomplete);

    impl fmt::Display for MockDisplay<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt_incomplete(f, self.0, self.1)
        }
    }

    #[test]
    fn hex_digest_helpers_enforce_exact_length_and_lowercase() {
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
        assert!(!valid_sha256(""));

        assert!(lowercase_hex("09af", 4));
        assert!(!lowercase_hex("09ag", 4));
        assert!(!lowercase_hex("09a", 4));
        assert!(lowercase_hex("", 0));
    }

    #[test]
    fn bounded_text_and_selector_reject_empty_overlong_nul_and_whitespace() {
        assert!(valid_bounded_text("ok text", 16));
        assert!(valid_bounded_text(&"a".repeat(256), 256));
        assert!(!valid_bounded_text("", 256));
        assert!(!valid_bounded_text(&"a".repeat(257), 256));
        assert!(!valid_bounded_text("bad\0nul", 256));

        assert!(valid_selector("lane::test_1!~", 256));
        assert!(!valid_selector("", 256));
        assert!(!valid_selector("has space", 256));
        assert!(!valid_selector("has\0nul", 256));
        assert!(!valid_selector("has\x7fdel", 256));
        assert!(!valid_selector("non-ascii-é", 256));
        assert!(!valid_selector(&"x".repeat(17), 16));
    }

    #[test]
    fn push_sha_records_only_invalid_digests() {
        let mut errors = Vec::new();
        push_sha(&mut errors, "valid_field", &"a".repeat(64));
        push_sha(&mut errors, String::from("short_field"), &"a".repeat(63));
        push_sha(&mut errors, "upper_field", &"A".repeat(64));
        assert_eq!(
            errors,
            vec![
                "short_field: invalid lowercase sha256 digest",
                "upper_field: invalid lowercase sha256 digest",
            ]
        );
    }

    #[test]
    fn incomplete_helpers_track_duplicates_missing_invalid_and_format() {
        let mut incomplete = MockIncomplete::default();
        assert!(!incomplete_any(&incomplete));

        let facts = [
            (MockCase::Alpha, true),
            (MockCase::Alpha, false),
            (MockCase::Gamma, true),
        ];
        let seen_count = collect_cases(
            &facts,
            [MockCase::Alpha, MockCase::Beta, MockCase::Gamma],
            &mut incomplete,
            |fact| fact.0,
            |fact, inc| {
                if !fact.1 {
                    push_invalid_fact(&mut inc.invalid_facts, fact.0, "ok");
                }
            },
        );

        assert_eq!(seen_count, 2);
        assert!(incomplete_any(&incomplete));
        assert_eq!(incomplete.duplicate_cases, vec!["alpha"]);
        assert_eq!(incomplete.missing_cases, vec!["beta"]);
        assert_eq!(incomplete.invalid_facts, vec!["alpha:ok"]);

        incomplete.mismatched_observations.push("gamma");
        incomplete.wrong_schema_version = true;
        assert_eq!(
            MockDisplay("ERR_MOCK_INCOMPLETE", &incomplete).to_string(),
            "ERR_MOCK_INCOMPLETE missing=1 duplicates=1 mismatched=1 invalid=1 wrong_schema=true"
        );
    }
}
