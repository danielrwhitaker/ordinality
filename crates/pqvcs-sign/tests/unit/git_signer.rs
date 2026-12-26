use pqvcs_sign::git_signer::{armor_signature, dearmor_signature, PGP_BEGIN, PGP_END};

#[test]
fn armor_and_dearmor_round_trip() {
    let raw = vec![0x42u8; 256];
    let armored = armor_signature(&raw);
    assert!(armored.starts_with(PGP_BEGIN));
    assert!(armored.trim_end().ends_with(PGP_END));
    let decoded = dearmor_signature(&armored).unwrap();
    assert_eq!(decoded, raw);
}

#[test]
fn dearmor_rejects_missing_block() {
    assert!(dearmor_signature("not a signature").is_err());
}
