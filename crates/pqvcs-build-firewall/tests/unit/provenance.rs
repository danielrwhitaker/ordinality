use pqvcs_build_firewall::provenance::{
    attest_closure, sha256_hex, ClosurePackage, SourceArchive, SourceReader,
};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;

struct MemoryReader {
    archives: BTreeMap<(String, String), Vec<u8>>,
}

impl SourceReader for MemoryReader {
    fn read_archive(&self, name: &str, version: &str) -> Result<Option<SourceArchive>, io::Error> {
        Ok(self
            .archives
            .get(&(name.to_owned(), version.to_owned()))
            .cloned()
            .map(SourceArchive::Bytes))
    }

    fn count_unused_archives(
        &self,
        _closure_archives: &BTreeSet<String>,
    ) -> Result<usize, io::Error> {
        Ok(0)
    }
}

fn package(name: &str, bytes: &[u8]) -> ClosurePackage {
    let sha = sha256_hex(bytes);
    ClosurePackage {
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        lock_sha256: sha.clone(),
        approved_sha256: sha,
        license: "MIT OR \"Apache-2.0\"".to_owned(),
        source: "registry+https://github.com/rust-lang/crates.io-index".to_owned(),
    }
}

#[test]
fn closure_digest_is_order_independent_and_json_is_structural() {
    let alpha = package("alpha", b"alpha");
    let beta = package("beta", b"beta");
    let mut archives = BTreeMap::new();
    archives.insert(("alpha".to_owned(), "1.0.0".to_owned()), b"alpha".to_vec());
    archives.insert(("beta".to_owned(), "1.0.0".to_owned()), b"beta".to_vec());
    let reader = MemoryReader { archives };
    let forward = attest_closure(&[alpha.clone(), beta.clone()], &reader).unwrap();
    let reverse = attest_closure(&[beta, alpha], &reader).unwrap();
    assert_eq!(forward.closure_digest(), reverse.closure_digest());
    assert_eq!(forward.to_cyclonedx_json(), reverse.to_cyclonedx_json());
    pqvcs_build_firewall::json::parse(&forward.to_cyclonedx_json()).unwrap();
    assert!(forward.serial_number().starts_with("urn:uuid:"));
    assert_eq!(forward.serial_number().len(), "urn:uuid:".len() + 36);
}

#[test]
fn vet_output_is_deterministic_and_uses_source_verified_criteria() {
    let alpha = package("alpha", b"alpha");
    let mut archives = BTreeMap::new();
    archives.insert(("alpha".to_owned(), "1.0.0".to_owned()), b"alpha".to_vec());
    let attestation = attest_closure(&[alpha], &MemoryReader { archives }).unwrap();
    let vet = attestation.to_vet_audit_toml();
    assert_eq!(vet, attestation.to_vet_audit_toml());
    assert!(vet.contains("[[audits.\"alpha\"]]"));
    assert!(vet.contains("criteria = \"source-verified\""));
    assert!(vet.contains("source hash verified offline against approved graph"));
}
