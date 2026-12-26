//! The stable JSON envelope used by machine-readable `pqvcs-sign` output.
//!
//! The schema is deliberately small: a command either writes one minified
//! success envelope to standard output or, when it was invoked with `--json`,
//! one minified error envelope to standard error. Keeping serialization here
//! avoids adding third-party dependencies to `pqvcs-sign`.

use std::io;
use std::path::PathBuf;

use crate::error::ToolError;
use crate::output;
pub use pqvcs_kernel_primitives::json::Json;
pub(crate) use pqvcs_kernel_primitives::json::{IoSink, JsonObject, JsonSink, JsonWriter};

/// The JSON envelope version. Additive fields do not change it; a breaking
/// change needs a new value.
pub const SCHEMA: &str = "ordinality.sign.v1";

fn write_path_array<S: JsonSink>(obj: &mut JsonObject<'_, S>, key: &str, paths: &[PathBuf]) {
    obj.field_array(key, |arr| {
        for p in paths {
            arr.str(&p.display().to_string());
        }
    });
}

fn write_error_extra<S: JsonSink>(obj: &mut JsonObject<'_, S>, error: &ToolError) {
    match error {
        ToolError::BatchSign {
            signed,
            uncertain,
            not_signed,
            ..
        } => {
            write_path_array(obj, "signed", signed);
            write_path_array(obj, "uncertain", uncertain);
            write_path_array(obj, "not_signed", not_signed);
        }
        ToolError::BatchVerify { verified, failed } => {
            write_path_array(obj, "verified", verified);
            obj.field_array("failed", |arr| {
                for (path, source) in failed {
                    let file_str = path.display().to_string();
                    let msg = source.to_string();
                    arr.object(|item| {
                        item.field_str("file", &file_str);
                        item.field_str("kind", source.stable_kind());
                        item.field_str("message", &msg);
                    });
                }
            });
        }
        _ => {}
    }
}

/// One success envelope, terminated by a newline.
pub(crate) fn success(command: &str, data: Json) -> String {
    pqvcs_kernel_primitives::json::success_envelope(SCHEMA, command, data)
}

/// Streams one minified, newline-terminated success envelope directly into
/// locked buffered standard output without materializing an intermediate
/// [`String`] or [`Json`] DOM tree.
pub(crate) fn write_success_stream(
    command: &str,
    write_data: impl FnOnce(&mut JsonWriter<IoSink<io::StdoutLock<'_>>>),
) -> Result<(), ToolError> {
    pqvcs_kernel_primitives::json::write_success_envelope_stream(
        io::stdout().lock(),
        SCHEMA,
        command,
        write_data,
    )
    .map_err(output::stdout_error)
}

/// One runtime-error envelope, terminated by a newline, streamed directly into
/// a pre-sized buffer without building [`Json::Object`] wrappers.
#[cfg(test)]
fn error_stream(
    command: &str,
    kind: &str,
    message: &str,
    capacity: usize,
    write_extra: impl FnOnce(&mut JsonObject<'_>),
) -> String {
    pqvcs_kernel_primitives::json::error_envelope_stream(
        SCHEMA,
        command,
        kind,
        message,
        capacity,
        write_extra,
    )
}

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `error.kind` is the stable machine-readable field.
#[cfg(test)]
pub(crate) fn error(command: &str, error: &ToolError) -> String {
    let kind = error.stable_kind();
    let message = error.to_string();
    let extra_capacity = match error {
        ToolError::BatchSign {
            signed,
            uncertain,
            not_signed,
            ..
        } => signed
            .len()
            .saturating_add(uncertain.len())
            .saturating_add(not_signed.len())
            .saturating_mul(64),
        ToolError::BatchVerify { verified, failed } => verified
            .len()
            .saturating_mul(64)
            .saturating_add(failed.len().saturating_mul(160)),
        _ => 0,
    };
    let capacity = 128usize
        .saturating_add(command.len())
        .saturating_add(kind.len())
        .saturating_add(message.len())
        .saturating_add(extra_capacity)
        .max(256);
    error_stream(command, kind, &message, capacity, |obj| {
        write_error_extra(obj, error);
    })
}

/// Streams one runtime-error envelope directly into locked buffered standard
/// error; write errors are ignored because there is nowhere left to report them.
pub fn write_error_stream(command: &str, error: &ToolError) {
    let message = error.to_string();
    let _ = pqvcs_kernel_primitives::json::write_error_envelope_stream(
        io::stderr().lock(),
        SCHEMA,
        command,
        error.stable_kind(),
        &message,
        |obj| {
            write_error_extra(obj, error);
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel_primitives::ArtifactError;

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
        let streamed =
            pqvcs_kernel_primitives::json::success_envelope_stream(SCHEMA, "version", 128, |w| {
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
}
