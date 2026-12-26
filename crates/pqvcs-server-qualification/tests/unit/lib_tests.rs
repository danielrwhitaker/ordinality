use pqvcs_server_qualification::conformance_index::m4_registry_keys;
use pqvcs_server_qualification::decoder_corpus::{
    compile_inventory, decoder_targets, historical_external_coverage, m4_decoder_corpus,
    m4_decoder_corpus_ref, supporting_targets, CORPUS_SCHEMA_VERSION,
};

#[test]
fn cached_decoder_corpus_matches_uncached_compilation() {
    let keys = m4_registry_keys();
    let mut targets = decoder_targets();
    targets.extend(supporting_targets());
    let external = historical_external_coverage();
    let uncached = compile_inventory(CORPUS_SCHEMA_VERSION, &keys, &targets, &external).unwrap();
    let first = m4_decoder_corpus_ref().unwrap();
    let second = m4_decoder_corpus_ref().unwrap();
    assert!(std::ptr::eq(first, second));
    assert_eq!(first, &uncached);
    assert_eq!(m4_decoder_corpus().unwrap(), *first);
}
