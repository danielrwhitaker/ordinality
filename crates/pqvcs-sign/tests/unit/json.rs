use pqvcs_kernel::ArtifactError;
use pqvcs_sign::json::success;
use pqvcs_sign::json::Json;
use pqvcs_sign::json::{error, SCHEMA};
use pqvcs_sign::ToolError;
use std::path::PathBuf;

#[test]
fn success_envelope_is_minified_and_newline_terminated() {
    let dom = success(
        "version",
        Json::Object(vec![("product", Json::text("pqvcs-sign"))]),
    );
    assert_eq!(
        dom,
        "{\"schema\":\"ordinality.sign.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"pqvcs-sign\"}}\n"
    );
    let streamed = pqvcs_kernel::json::success_envelope_stream(SCHEMA, "version", 128, |w| {
        w.object(|obj| {
            obj.field_str("product", "pqvcs-sign");
        });
    });
    assert_eq!(streamed, dom);
}

#[test]
fn error_envelope_uses_stable_kind() {
    let err = ToolError::Verify(ArtifactError::DigestMismatch);
    assert_eq!(
        error("verify", &err),
        "{\"schema\":\"ordinality.sign.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"digest_mismatch\",\"message\":\"digest mismatch: the file's bytes differ from the signed ones\"}}\n"
    );
}

#[test]
fn batch_sign_error_envelope_includes_partial_arrays() {
    let err = ToolError::BatchSign {
        failed: PathBuf::from("b"),
        source: Box::new(ToolError::OutputExists(PathBuf::from("b.pqsig"))),
        signed: vec![PathBuf::from("a")],
        uncertain: vec![],
        not_signed: vec![PathBuf::from("b"), PathBuf::from("c")],
    };
    let rendered = error("sign", &err);
    assert!(rendered.ends_with('\n'));
    assert!(rendered.contains("\"kind\":\"output_exists\""));
    assert!(rendered.contains("\"signed\":[\"a\"]"));
    assert!(rendered.contains("\"uncertain\":[]"));
    assert!(rendered.contains("\"not_signed\":[\"b\",\"c\"]"));
}

#[test]
fn batch_verify_error_envelope_includes_verified_and_failed() {
    let err = ToolError::BatchVerify {
        verified: vec![PathBuf::from("a")],
        failed: vec![(
            PathBuf::from("b"),
            ToolError::Verify(ArtifactError::RepoMismatch),
        )],
    };
    let rendered = error("verify", &err);
    assert!(rendered.ends_with('\n'));
    assert!(rendered.contains("\"kind\":\"repo_mismatch\""));
    assert!(rendered.contains("\"verified\":[\"a\"]"));
    assert!(rendered.contains("\"file\":\"b\""));
    assert!(rendered.contains("\"failed\":[{\"file\":\"b\",\"kind\":\"repo_mismatch\""));
}
