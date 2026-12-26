use pqvcs_kernel::error::DecodeError;

#[test]
fn untrusted_bytes_are_escaped_and_truncated() {
    let long = vec![b'\n'; 200];
    let msg = DecodeError::UnknownRecord { tag: long }.to_string();
    assert!(!msg.contains('\n'));
    assert!(msg.ends_with("...\""));
    assert!(msg.len() < 200);
}
