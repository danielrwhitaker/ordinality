//! The stable JSON envelope used by machine-readable `ord` output.
//!
//! The schema is deliberately small: a command either writes one minified
//! success envelope to standard output or, when it was invoked with `--json`,
//! one minified error envelope to standard error. Keeping serialization here
//! avoids making the schema depend on a serialization crate's formatting
//! choices.

use crate::CliError;
pub use pqvcs_kernel::json::Json;

/// The JSON envelope version. Additive fields do not change it; a breaking
/// change needs a new value.
pub const SCHEMA: &str = "ordinality.cli.v1";

/// One success envelope, terminated by a newline.
pub fn success(command: &str, data: Json) -> String {
    pqvcs_kernel::json::success_envelope(SCHEMA, command, data)
}

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `error.kind` is the stable machine-readable field.
pub fn error(command: &str, error: &CliError) -> String {
    pqvcs_kernel::json::error_envelope(
        SCHEMA,
        command,
        error.stable_kind(),
        error.to_string(),
        Vec::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_envelope_is_minified_and_newline_terminated() {
        assert_eq!(
            success("version", Json::Object(vec![("product", Json::text("Ordinality"))])),
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\"}}\n"
        );
    }
}
