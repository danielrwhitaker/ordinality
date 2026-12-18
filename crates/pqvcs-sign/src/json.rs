//! The stable JSON envelope used by machine-readable `pqvcs-sign` output.
//!
//! The schema is deliberately small: a command either writes one minified
//! success envelope to standard output or, when it was invoked with `--json`,
//! one minified error envelope to standard error. Keeping serialization here
//! avoids adding third-party dependencies to `pqvcs-sign`.

use std::path::PathBuf;

use crate::error::ToolError;
pub use pqvcs_kernel::json::Json;

/// The JSON envelope version. Additive fields do not change it; a breaking
/// change needs a new value.
pub const SCHEMA: &str = "ordinality.sign.v1";

fn path_array(paths: &[PathBuf]) -> Json {
    Json::Array(
        paths
            .iter()
            .map(|p| Json::text(p.display().to_string()))
            .collect(),
    )
}

/// One success envelope, terminated by a newline.
pub fn success(command: &str, data: Json) -> String {
    pqvcs_kernel::json::success_envelope(SCHEMA, command, data)
}

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `error.kind` is the stable machine-readable field.
pub fn error(command: &str, error: &ToolError) -> String {
    let extra_fields = match error {
        ToolError::BatchSign {
            signed,
            uncertain,
            not_signed,
            ..
        } => vec![
            ("signed", path_array(signed)),
            ("uncertain", path_array(uncertain)),
            ("not_signed", path_array(not_signed)),
        ],
        ToolError::BatchVerify { verified, failed } => vec![
            ("verified", path_array(verified)),
            (
                "failed",
                Json::Array(
                    failed
                        .iter()
                        .map(|(path, source)| {
                            Json::Object(vec![
                                ("file", Json::text(path.display().to_string())),
                                ("kind", Json::text(source.stable_kind())),
                                ("message", Json::text(source.to_string())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ],
        _ => Vec::new(),
    };
    pqvcs_kernel::json::error_envelope(
        SCHEMA,
        command,
        error.stable_kind(),
        error.to_string(),
        extra_fields,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::ArtifactError;

    #[test]
    fn success_envelope_is_minified_and_newline_terminated() {
        assert_eq!(
            success(
                "version",
                Json::Object(vec![("product", Json::text("pqvcs-sign"))])
            ),
            "{\"schema\":\"ordinality.sign.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"pqvcs-sign\"}}\n"
        );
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
}
