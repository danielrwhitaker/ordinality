mod tests {
    use pqvcs_server_qualification::conformance_index::{
        m4_registry_keys, EvidenceKind, RegistryActivation, RegistryKey,
    };
    use pqvcs_server_qualification::decoder_corpus::{
        allocation_bound, compile_inventory, decoder_targets, historical_external_coverage,
        m4_decoder_corpus, supporting_targets, CorpusError, CorpusIncomplete, ExternalCorpus,
        FuzzTarget, TargetOwner, TargetScope, ALLOCATION_MULTIPLIER, CLI_WCSTATE_CORPUS,
        CORPUS_SCHEMA_VERSION, KERNEL_LEGACY_CORPUS, RECORD_MAX_INPUT_BYTES,
    };
    use pqvcs_server_qualification::decoder_corpus::{expected_max_input, target, valid_fuzz_name};

    // Feature: m4-server-core, Property AT-13/AT-C19: decoder-corpus closure, bounded targets and missing-codec mutants

    fn compile_parts() -> (Vec<RegistryKey>, Vec<FuzzTarget>, Vec<ExternalCorpus>) {
        let keys = m4_registry_keys();
        let mut targets = decoder_targets();
        targets.extend(supporting_targets());
        let external = historical_external_coverage();
        (keys, targets, external)
    }

    fn incomplete(
        keys: &[RegistryKey],
        targets: &[FuzzTarget],
        external: &[ExternalCorpus],
    ) -> CorpusIncomplete {
        match compile_inventory(CORPUS_SCHEMA_VERSION, keys, targets, external) {
            Err(CorpusError::MissingCodec(report)) => *report,
            Ok(_) => panic!("corpus mutant unexpectedly compiled"),
        }
    }

    #[test]
    fn at13_inventory_compiles_every_m4_decoder_target() {
        let corpus = m4_decoder_corpus().unwrap();
        assert_eq!(corpus.len(), 35);
        assert!(!corpus.is_empty());
        for (record_type, target) in corpus.targets() {
            assert_eq!(target.record_type, record_type);
            assert_eq!(target.owner, TargetOwner::ServerCore);
            assert_eq!(target.scope, TargetScope::RegistryRecord);
            assert_eq!(target.allocation_multiplier, ALLOCATION_MULTIPLIER);
            assert_eq!(target.max_input_bytes, expected_max_input(record_type));
            assert!(target
                .cases
                .iter()
                .any(|case| case.polarity == EvidenceKind::Positive));
            assert!(valid_fuzz_name(target.fuzz_target));
        }
        assert_eq!(corpus.external_coverages().count(), 26);
        let wcstate = corpus.external_coverage("wcstate/v1").unwrap();
        assert_eq!(wcstate.owner, TargetOwner::CliLegacy);
        assert_eq!(wcstate.corpus, CLI_WCSTATE_CORPUS);
    }

    #[test]
    fn at13_allocation_bound_is_exactly_eight_times_input_len() {
        assert_eq!(allocation_bound(0), Some(0));
        assert_eq!(allocation_bound(1), Some(8));
        assert_eq!(allocation_bound(32_768), Some(262_144));
        assert_eq!(allocation_bound(usize::MAX), None);
        for (_, target) in m4_decoder_corpus().unwrap().targets() {
            let bound = allocation_bound(target.max_input_bytes).unwrap();
            assert_eq!(bound, target.max_input_bytes * ALLOCATION_MULTIPLIER);
            assert_eq!(
                target.allocation_budget(target.max_input_bytes),
                Some(bound)
            );
            assert_eq!(target.allocation_budget(target.max_input_bytes + 1), None);
        }
    }

    #[test]
    fn at13_missing_codec_is_refused_as_missingcodec() {
        let (keys, targets, external) = compile_parts();
        let targets: Vec<_> = targets
            .into_iter()
            .filter(|target| target.record_type != "envelope/v2")
            .collect();
        let report = incomplete(&keys, &targets, &external);
        assert!(report
            .missing_codecs
            .iter()
            .any(|key| key.record_type == "envelope/v2"));
        assert!(CorpusError::MissingCodec(Box::new(report))
            .to_string()
            .starts_with("ERR_MISSING_CODEC"));
    }

    #[test]
    fn at13_orphan_and_forbidden_targets_are_refused() {
        let (keys, mut targets, external) = compile_parts();
        let mut orphan = target(
            "not-in-registry/v1",
            "fuzz_decode_not_in_registry_v1",
            "decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target",
        );
        targets.push(orphan.clone());
        let report = incomplete(&keys, &targets, &external);
        assert_eq!(report.orphan_targets, vec!["not-in-registry/v1"]);
        targets.pop();

        orphan.record_type = "tag/v1";
        orphan.fuzz_target = "fuzz_decode_tag_v1";
        targets.push(orphan);
        let report = incomplete(&keys, &targets, &external);
        assert!(report
            .forbidden_targets
            .iter()
            .any(|key| key.record_type == "tag/v1"));
    }

    #[test]
    fn at13_duplicate_targets_and_duplicate_fuzz_names_are_refused() {
        let (keys, mut targets, external) = compile_parts();
        let duplicate = targets
            .iter()
            .find(|target| target.record_type == "envelope/v2")
            .unwrap()
            .clone();
        targets.push(duplicate);
        let report = incomplete(&keys, &targets, &external);
        assert!(report.duplicate_targets.contains(&"envelope/v2"));
        assert!(report
            .duplicate_fuzz_targets
            .contains(&"fuzz_decode_envelope_v2"));
    }

    #[test]
    fn at13_caseless_and_wrong_bounded_targets_are_refused() {
        let (keys, mut targets, external) = compile_parts();
        let index = targets
            .iter()
            .position(|target| target.record_type == "policy/v1")
            .unwrap();
        targets[index].cases.clear();
        let report = incomplete(&keys, &targets, &external);
        assert_eq!(report.missing_positive_cases, vec!["policy/v1"]);

        let (keys, mut targets, external) = compile_parts();
        let index = targets
            .iter()
            .position(|target| target.record_type == "policy/v1")
            .unwrap();
        targets[index].allocation_multiplier = 7;
        let report = incomplete(&keys, &targets, &external);
        assert_eq!(report.invalid_bounds, vec!["policy/v1"]);

        let (keys, mut targets, external) = compile_parts();
        let index = targets
            .iter()
            .position(|target| target.record_type == "policy/v1")
            .unwrap();
        targets[index].max_input_bytes = RECORD_MAX_INPUT_BYTES - 1;
        let report = incomplete(&keys, &targets, &external);
        assert_eq!(report.invalid_bounds, vec!["policy/v1"]);
    }

    #[test]
    fn at13_deleted_variant_case_is_registry_incomplete() {
        let (keys, mut targets, external) = compile_parts();
        let index = targets
            .iter()
            .position(|target| target.record_type == "capsule/v1")
            .unwrap();
        targets[index]
            .cases
            .retain(|case| case.variant != "kind-2-proof");
        let report = incomplete(&keys, &targets, &external);
        assert!(report
            .missing_variant_cases
            .iter()
            .any(|key| key.record_type == "capsule/v1" && key.variant == "kind-2-proof"));
    }

    #[test]
    fn at13_historical_rows_need_explicit_kernel_ownership_not_a_server_codec() {
        let (keys, targets, external) = compile_parts();
        let external: Vec<_> = external
            .into_iter()
            .filter(|row| row.record_type != "action/v1")
            .collect();
        let report = incomplete(&keys, &targets, &external);
        assert!(report
            .missing_external_coverage
            .iter()
            .any(|key| key.record_type == "action/v1"));

        let (keys, mut targets, external) = compile_parts();
        targets.push(target(
            "action/v1",
            "fuzz_decode_legacy_action_v1",
            "decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target",
        ));
        let report = incomplete(&keys, &targets, &external);
        assert!(report
            .forbidden_targets
            .iter()
            .any(|key| key.record_type == "action/v1"));
    }

    #[test]
    fn at13_wrong_schema_version_is_refused() {
        let (keys, targets, external) = compile_parts();
        let report = match compile_inventory("m4-decoder-corpus/v0", &keys, &targets, &external) {
            Err(CorpusError::MissingCodec(report)) => report,
            Ok(_) => panic!("wrong corpus schema unexpectedly compiled"),
        };
        assert!(report.wrong_schema_version);
    }

    #[test]
    fn atc19_agentrun_and_e5_targets_are_bounded_without_dual_graph_inventory() {
        let corpus = m4_decoder_corpus().unwrap();
        let agentrun = corpus.get("agentrun/v1").unwrap();
        assert!(agentrun
            .cases_for("kind-3-observer-summary", EvidenceKind::Positive)
            .next()
            .is_some());
        assert!(agentrun
            .cases_for("extended-terminal", EvidenceKind::Refusal)
            .next()
            .is_some());

        let e5 = corpus.supporting_target("e5-summary/blob").unwrap();
        assert_eq!(e5.scope, TargetScope::SupportingCodec);
        assert_eq!(e5.fuzz_target, "fuzz_decode_e5_summary");
        assert_eq!(e5.max_input_bytes, RECORD_MAX_INPUT_BYTES);
        assert_eq!(
            allocation_bound(e5.max_input_bytes),
            Some(ALLOCATION_MULTIPLIER * RECORD_MAX_INPUT_BYTES)
        );
        assert!(e5
            .cases
            .iter()
            .any(|case| case.test_selector == "e5_attachment::tests::kinds_roundtrip"));
        assert!(e5.cases.iter().any(|case| {
            case.id == "malformed-summary-refusal"
                && case.polarity == EvidenceKind::Refusal
                && case.variant == "base"
                && case.test_selector
                    == "e5_attachment::tests::decode_negatives_have_exact_positions"
        }));

        // This task inventories decoder targets only. The dual-graph qualified
        // test-name comparison belongs to task 6.9 and must not be smuggled in
        // as a second, unsupported E5 codec target.
        assert_eq!(corpus.supporting_targets().count(), 1);
    }

    #[test]
    fn atc19_supporting_codecs_are_closed_and_e5_is_required() {
        let (keys, mut targets, external) = compile_parts();
        targets.retain(|target| target.record_type != "e5-summary/blob");
        let report = incomplete(&keys, &targets, &external);
        assert_eq!(report.missing_supporting_codecs, vec!["e5-summary/blob"]);

        let (keys, mut targets, external) = compile_parts();
        let mut unknown = targets
            .iter()
            .find(|target| target.scope == TargetScope::SupportingCodec)
            .unwrap()
            .clone();
        unknown.record_type = "unknown-support/v1";
        unknown.fuzz_target = "fuzz_decode_unknown_support_v1";
        targets.push(unknown);
        let report = incomplete(&keys, &targets, &external);
        assert!(report.orphan_targets.contains(&"unknown-support/v1"));

        let (keys, mut targets, external) = compile_parts();
        let mut reserved = targets
            .iter()
            .find(|target| target.scope == TargetScope::SupportingCodec)
            .unwrap()
            .clone();
        reserved.record_type = "tag/v1";
        reserved.fuzz_target = "fuzz_decode_tag_support";
        targets.push(reserved);
        let report = incomplete(&keys, &targets, &external);
        assert!(report
            .forbidden_targets
            .iter()
            .any(|key| key.record_type == "tag/v1"));
    }

    #[test]
    fn at13_external_coverage_rejects_non_historical_rows() {
        for record_type in ["envelope/v2", "tag/v1", "not-registered/v1"] {
            let (keys, targets, mut external) = compile_parts();
            external.push(ExternalCorpus {
                record_type,
                owner: TargetOwner::KernelLegacy,
                corpus: KERNEL_LEGACY_CORPUS,
            });
            let report = incomplete(&keys, &targets, &external);
            assert!(report.invalid_external_coverage.contains(&record_type));
        }
    }

    #[test]
    fn at13_conflicting_base_registry_rows_are_order_independent_errors() {
        let keys = m4_registry_keys();
        let original = *keys
            .iter()
            .find(|key| key.record_type == "envelope/v2" && key.variant == "base")
            .unwrap();
        let forbidden = RegistryKey {
            activation: RegistryActivation::ReservedRefused,
            ..original
        };
        for pair in [[original, forbidden], [forbidden, original]] {
            let mut registry: Vec<_> = keys
                .iter()
                .copied()
                .filter(|key| key != &original)
                .collect();
            registry.extend(pair);
            let (_, targets, external) = compile_parts();
            let report = incomplete(&registry, &targets, &external);
            assert!(report.duplicate_registry_keys.contains(&"envelope/v2"));
        }
    }

    #[test]
    fn at13_test_selectors_require_nonempty_rust_identifier_segments() {
        for selector in [
            "::",
            "codec::tests::",
            "codec::::case",
            "codec::tests::bad-name",
            "codec::tests::9case",
        ] {
            let (keys, mut targets, external) = compile_parts();
            let target = targets
                .iter_mut()
                .find(|target| target.record_type == "policy/v1")
                .unwrap();
            target.cases[0].test_selector = selector;
            let report = incomplete(&keys, &targets, &external);
            assert!(report.invalid_targets.contains(&"policy/v1"), "{selector}");
        }
    }

    #[test]
    fn at13_companion_refusal_must_cover_the_base_variant() {
        let (keys, mut targets, external) = compile_parts();
        let intent = targets
            .iter_mut()
            .find(|target| target.record_type == "intent/v1")
            .unwrap();
        intent
            .cases
            .iter_mut()
            .find(|case| case.polarity == EvidenceKind::Refusal)
            .unwrap()
            .variant = "unrelated-variant";
        let report = incomplete(&keys, &targets, &external);
        assert!(report.missing_refusal_cases.contains(&"intent/v1"));
    }
}
