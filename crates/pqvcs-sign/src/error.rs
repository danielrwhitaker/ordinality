//! The tool's error type. Every failure maps to exit status 1 (Requirement 9.9).
//!
//! No variant holds key material, and no message echoes secret input
//! (Requirements 2.9, 16.4).

use std::path::PathBuf;

use pqvcs_kernel_primitives::crypto::Profile;
use pqvcs_kernel_primitives::{ArtifactError, PrimitiveError};

/// Why a command failed.
#[derive(thiserror::Error, Debug)]
pub enum ToolError {
    /// A kernel operation failed, including every secret-key error.
    #[error("{0}")]
    Kernel(#[from] PrimitiveError),
    /// Verification or decoding of a Signature_File failed, with one typed
    /// reason (Requirement 9.8).
    #[error("{}", verify_reason(.0))]
    Verify(#[from] ArtifactError),
    /// The Key_Store or a key file can't be used: unreadable, damaged, already
    /// exists, bad permissions, wrong owner, or no location found.
    #[error("{}: {reason}", path.display())]
    KeyStore {
        /// The file or directory concerned.
        path: PathBuf,
        /// A fixed description of what is wrong.
        reason: &'static str,
    },
    /// `CI` is set, no key was supplied and no laptop key exists (Requirement 3.9).
    #[error(
        "CI is set and no signing key was supplied: run `pqvcs-sign setup-ci --repo <owner/name>` \
         and pass the key in PQVCS_SIGNING_KEY or with --key-file"
    )]
    CiNeedsKey,
    /// `--profile` differs from the key's profile (Requirement 3.8).
    #[error(
        "this key has the {} profile, but --profile asked for {}. A key's profile is fixed \
         when the key is created; to sign with the {} profile, make a key with \
         `pqvcs-sign keygen --out <file> --profile {}` and pass it with --key-file <file>",
        crate::keys::profile_name(*.key),
        crate::keys::profile_name(*.asked),
        crate::keys::profile_name(*.asked),
        crate::keys::profile_name(*.asked)
    )]
    ProfileFixed {
        /// The existing key's profile.
        key: Profile,
        /// The profile asked for.
        asked: Profile,
    },
    /// The Actions secret already exists and `--replace` was not given (Requirement 4.10).
    #[error(
        "The secret {name} already exists. Replacing it destroys the old signing key for good, \
         and everyone who pinned its Key_ID will reject new releases until they pin the new \
         one. Run again with --replace to do that."
    )]
    SecretExists {
        /// The secret's name.
        name: String,
    },
    /// `gh` is missing or failed. Never includes the secret.
    #[error("gh: {0}")]
    Gh(String),
    /// A Signature_File already exists at an output path and `--force` was not given.
    #[error("{} already exists; use --force to replace it", .0.display())]
    OutputExists(PathBuf),
    /// Two inputs would write the same Signature_File.
    #[error(
        "two inputs would write the same signature file {}, or it is one of the inputs",
        .0.display()
    )]
    OutputCollision(PathBuf),
    /// Signing without `--force` needs hard links, which this filesystem lacks.
    #[error(
        "{}: this filesystem has no hard links; use --force or another --out-dir",
        .0.display()
    )]
    NoHardLinks(PathBuf),
    /// An output or key file was linked or renamed into place, but the
    /// directory flush failed. It may be present after a crash, so callers
    /// must not treat the operation as simply unpublished.
    #[error(
        "{} was published, but its directory could not be synchronized; durability is uncertain ({source})",
        path.display()
    )]
    PublicationUncertain {
        /// The file concerned.
        path: PathBuf,
        /// Why the directory synchronization failed.
        source: std::io::Error,
    },
    /// An input is not a regular file (Requirement 5.6).
    #[error("{} is not a regular file", .0.display())]
    NotRegularFile(PathBuf),
    /// An I/O error on a named path.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path concerned.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A `--key-file` for verification is oversized, malformed, empty, or not valid UTF-8.
    #[error("{}: {reason}", path.display())]
    KeyFile {
        /// The key file concerned.
        path: PathBuf,
        /// What is wrong with the key file.
        reason: String,
    },
    /// A `--sig-dir` for verification is missing, unreadable, or not a directory.
    #[error("{}: {reason}", path.display())]
    SigDir {
        /// The signature directory path concerned.
        path: PathBuf,
        /// What is wrong with the signature directory.
        reason: String,
    },
    /// Batch signing failed after planning succeeded, carrying partial progress
    /// for structured JSON error reporting.
    #[error("{source}")]
    BatchSign {
        /// The input file whose signing failed.
        failed: PathBuf,
        /// The underlying error.
        source: Box<ToolError>,
        /// Input files signed before the failure.
        signed: Vec<PathBuf>,
        /// Input files published whose directory flush failed.
        uncertain: Vec<PathBuf>,
        /// Input files that were not signed.
        not_signed: Vec<PathBuf>,
    },
    /// Batch verification failed for one or more files, carrying per-file
    /// results for structured JSON error reporting.
    #[error(
        "{} of {} files failed verification",
        failed.len(),
        verified.len().saturating_add(failed.len())
    )]
    BatchVerify {
        /// Input files that passed verification.
        verified: Vec<PathBuf>,
        /// Input files that failed verification and their reasons.
        failed: Vec<(PathBuf, ToolError)>,
    },
    /// A `--revocation-file` is unreadable, oversized, malformed, or has an invalid signature.
    #[error("revocation manifest {}: {reason}", path.display())]
    RevocationManifest {
        /// The revocation manifest path concerned.
        path: PathBuf,
        /// What is wrong with the manifest.
        reason: String,
    },
    /// The signing key was revoked in the supplied revocation manifest.
    #[error("{}", key_revoked_message(.key_id, .reason, .replacement.as_deref()))]
    KeyRevoked {
        /// The revoked Key_ID (96 lowercase hex characters).
        key_id: String,
        /// The revocation reason recorded in the manifest.
        reason: String,
        /// Optional replacement Key_ID recorded in a rotation or revocation entry.
        replacement: Option<String>,
    },
    /// Offline or online OIDC attestation, discovery, or JWKS verification failed.
    #[error("oidc verification failed: {0}")]
    OidcVerification(String),
    /// Transparency log submission, checkpoint, or Merkle inclusion proof verification failed.
    #[error("transparency log verification failed: {0}")]
    TlogVerification(String),
    /// A pluggable signer backend (OS keychain, PKCS#11 HSM, or cloud KMS) failed.
    #[error("signer backend failed: {0}")]
    SignerBackend(String),
    /// A Git signing or verification operation failed.
    #[error("git-signer: {0}")]
    GitSigner(String),
}

impl ToolError {
    /// The stable machine-readable kind used in JSON error envelopes.
    ///
    /// These values identify the failure category for programmatic handling
    /// without making every human message word part of the stable interface.
    pub fn stable_kind(&self) -> &'static str {
        match self {
            Self::Kernel(_) => "kernel_error",
            Self::Verify(e) => artifact_error_kind(e),
            Self::KeyStore { .. } => "key_store_error",
            Self::KeyFile { .. } => "key_file_error",
            Self::SigDir { .. } => "sig_dir_error",
            Self::CiNeedsKey => "ci_needs_key",
            Self::ProfileFixed { .. } => "profile_fixed",
            Self::SecretExists { .. } => "secret_exists",
            Self::Gh(_) => "gh_error",
            Self::OutputExists(_) => "output_exists",
            Self::OutputCollision(_) => "output_collision",
            Self::NoHardLinks(_) => "no_hard_links",
            Self::PublicationUncertain { .. } => "publication_uncertain",
            Self::NotRegularFile(_) => "not_regular_file",
            Self::Io { .. } => "io_error",
            Self::BatchSign { source, .. } => source.stable_kind(),
            Self::BatchVerify { failed, .. } => failed
                .first()
                .map_or("batch_verify_failed", |(_, e)| e.stable_kind()),
            Self::RevocationManifest { .. } => "revocation_manifest_error",
            Self::KeyRevoked { .. } => "key_revoked",
            Self::OidcVerification(_) => "oidc_verification_failed",
            Self::TlogVerification(_) => "tlog_verification_failed",
            Self::SignerBackend(_) => "signer_backend_error",
            Self::GitSigner(_) => "git_signer_error",
        }
    }

    /// Returns `true` when this error is a pre-verification setup failure
    /// (such as a bad `--key-file`, `--sig-dir`, or `--revocation-file`) rather
    /// than a failed artifact verification.
    pub fn is_verify_setup_error(&self) -> bool {
        matches!(
            self,
            Self::KeyFile { .. } | Self::SigDir { .. } | Self::RevocationManifest { .. }
        )
    }
}

fn key_revoked_message(key_id: &str, reason: &str, replacement: Option<&str>) -> String {
    match replacement {
        Some(rep) => format!(
            "key revoked: signing key {key_id} was revoked ({reason}); replacement key is {rep}"
        ),
        None => format!("key revoked: signing key {key_id} was revoked ({reason})"),
    }
}

fn artifact_error_kind(e: &ArtifactError) -> &'static str {
    match e {
        ArtifactError::NoPins => "no_pins",
        ArtifactError::TooLarge => "signature_too_large",
        ArtifactError::Malformed(_) => "malformed_signature",
        ArtifactError::KeyNotPinned { .. } => "key_not_pinned",
        ArtifactError::ProfileMismatch { .. } => "profile_mismatch",
        ArtifactError::UnsupportedInThisBuild { .. } => "unsupported_in_this_build",
        ArtifactError::BadSignature(_) => "bad_signature",
        ArtifactError::LengthMismatch { .. } => "length_mismatch",
        ArtifactError::DigestMismatch => "digest_mismatch",
        ArtifactError::NameMismatch => "name_mismatch",
        ArtifactError::RepoMismatch => "repo_mismatch",
        ArtifactError::RevisionMismatch => "revision_mismatch",
        ArtifactError::TagMismatch => "tag_mismatch",
        ArtifactError::RunMismatch => "run_mismatch",
        ArtifactError::DigestNotPinned => "digest_not_pinned",
        ArtifactError::Io(_) => "io_error",
    }
}

/// The reason shown for a failed verification. The kernel's wording, except
/// where the user needs to know what to do next.
fn verify_reason(e: &ArtifactError) -> String {
    match e {
        ArtifactError::KeyNotPinned { signer } => format!(
            "key not pinned: this file claims to be signed by key {}, which you did not pin. \
             Pin only a Key_ID the project publishes, never one read from a signature file.",
            hex::encode(signer.as_bytes())
        ),
        ArtifactError::DigestMismatch => {
            "digest mismatch: the file's bytes differ from the signed ones".to_owned()
        }
        ArtifactError::NameMismatch => {
            "name mismatch: the signature was not made for a file with this name".to_owned()
        }
        ArtifactError::RepoMismatch => {
            "repository mismatch: the signature was not made for this source repository".to_owned()
        }
        ArtifactError::RevisionMismatch => {
            "revision mismatch: the signature was not made for this source revision".to_owned()
        }
        ArtifactError::TagMismatch => {
            "tag mismatch: the signature was not made for this release tag".to_owned()
        }
        ArtifactError::RunMismatch => {
            "run mismatch: the signature was not made for this CI run".to_owned()
        }
        ArtifactError::DigestNotPinned => {
            "digest not pinned: the file's digest differs from the one given with --digest"
                .to_owned()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::ToolError;
    use crate::setup_ci::SetupCiArgs;

    #[derive(Debug, Parser)]
    struct SetupCiHarness {
        #[arg(long)]
        json: bool,
        #[arg(short = 'q', long)]
        quiet: bool,
        #[command(flatten)]
        args: SetupCiArgs,
    }

    #[test]
    fn ci_needs_key_hint_includes_required_repo_flag_and_parses() {
        let msg = ToolError::CiNeedsKey.to_string();
        assert!(
            msg.contains("pqvcs-sign setup-ci --repo <owner/name>"),
            "{msg}"
        );
        let parsed = SetupCiHarness::try_parse_from(["setup-ci", "--repo", "owner/name"])
            .expect("printed setup-ci hint should parse cleanly with clap");
        assert_eq!(parsed.args.repo, "owner/name");
    }
}
