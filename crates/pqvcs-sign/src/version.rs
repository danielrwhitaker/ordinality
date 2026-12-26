//! `--version`: the version, the build kind and the composite algorithm ID
//! (Requirement 11.5), and the build note printed next to new Key_IDs
//! (Requirement 11.2). Task 5.5.

use pqvcs_kernel::crypto::{default_composite_algorithm, SigAlgorithm};

use crate::display::escape;
use crate::error::ToolError;
use crate::json;
use crate::output::OutputMode;

/// Whether this is a Default_Build, which signs composite keys with the
/// RFC 10073 algorithm ID. An Interim_Build (`--no-default-features`) uses
/// the interim ID.
pub(crate) fn is_default_build() -> bool {
    default_composite_algorithm() == SigAlgorithm::CompositeMlDsa87EcdsaP384
}

/// The build description `--version` prints in parentheses.
pub(crate) fn build_description() -> String {
    let alg = escape(default_composite_algorithm().id());
    if is_default_build() {
        format!("default build; signs with {alg}")
    } else {
        format!("interim build; signs with {alg}; can't verify RFC 10073 signatures")
    }
}

/// The note printed next to a newly created Key_ID in an Interim_Build
/// (Requirement 11.2), or `None` in a Default_Build.
pub(crate) fn interim_key_note(alg: SigAlgorithm) -> Option<String> {
    (alg == SigAlgorithm::InterimMlDsa87EcdsaP384).then(|| {
        format!(
            "Note: this is an interim build, so the key uses {} instead of the RFC 10073 \
             algorithm ID. Default builds verify its signatures; this build can't verify \
             RFC 10073 signatures.",
            escape(alg.id())
        )
    })
}

/// `pqvcs-sign --version`.
pub fn version() -> Result<(), ToolError> {
    version_with_mode(OutputMode::Human)
}

/// Like [`version`], formatting output according to `mode`.
pub(crate) fn version_with_mode(mode: OutputMode) -> Result<(), ToolError> {
    match mode {
        OutputMode::Human => {
            outln!(
                "pqvcs-sign {} ({})",
                env!("CARGO_PKG_VERSION"),
                build_description()
            );
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let build_kind = if is_default_build() {
                "default"
            } else {
                "interim"
            };
            let alg = escape(default_composite_algorithm().id());
            json::write_success_stream("version", |w| {
                w.object(|obj| {
                    obj.field_str("product", "pqvcs-sign");
                    obj.field_str("version", env!("CARGO_PKG_VERSION"));
                    obj.field_str("build_kind", build_kind);
                    obj.field_str("composite_algorithm", &alg);
                });
            })
        }
    }
}
