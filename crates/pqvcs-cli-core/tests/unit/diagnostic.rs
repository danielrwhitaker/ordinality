use pqvcs_cli_core::diagnostic::CliDiagnostic;
use pqvcs_cli_core::error::CliError;
use std::io;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::Duration;

use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::error::{
    ArtifactError, DecodeError, DelegationError, KernelError, ProofError, SigError,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::identity::KeyState;
use pqvcs_kernel::log::ServerEnvelope;
use pqvcs_keystore::KeyStoreError;

fn assert_plain_user_diagnostic(label: &str, diag: &CliDiagnostic, require_hint: bool) {
    assert!(!diag.summary.is_empty(), "{label}: empty summary");
    if require_hint {
        let hint = diag.hint.as_deref().unwrap_or("");
        assert!(!hint.is_empty(), "{label}: missing hint");
    }
    for (field, text) in [
        ("summary", diag.summary.as_str()),
        ("hint", diag.hint.as_deref().unwrap_or("")),
    ] {
        assert!(
            !text.contains('\x1b') && !text.contains('\n') && !text.contains('\r'),
            "{label} {field} contains unescaped control char: {text:?}"
        );
        for forbidden in [
            "LockMode::Write",
            "PQVCS_KEY_DIR",
            "reopen the log",
            "KeyId(",
            "NotYetAdded",
            "Profile::",
            "ArtifactError::",
        ] {
            assert!(
                !text.contains(forbidden),
                "{label} {field} leaked internal jargon {forbidden:?}: {text:?}"
            );
        }
    }
}

fn dummy_object_id() -> ObjectId {
    ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"test")
}

fn dummy_key_id() -> KeyId {
    KeyId::from_slice(&[0xab; 48]).unwrap()
}

fn dummy_envelope() -> Box<ServerEnvelope> {
    Box::new(ServerEnvelope {
        index: 1,
        prev_entry_hash: vec![0x00; 48],
        entry_id: vec![0xaa; 48],
        sig_hash: vec![0xbb; 48],
        server_time: 1_700_000_000_000,
        identity_position: 1,
        merge_record: None,
    })
}

#[test]
fn every_kernel_error_variant_maps_to_plain_language_with_hint() {
    let kernel_errors: Vec<(&str, KernelError)> = vec![
        ("Decode::TrailingBytes", DecodeError::TrailingBytes.into()),
        ("Decode::Truncated", DecodeError::Truncated.into()),
        (
            "Decode::UnknownRecord",
            DecodeError::UnknownRecord {
                tag: b"bad\x1b[31m\n".to_vec(),
            }
            .into(),
        ),
        (
            "Decode::LengthExceedsInput",
            DecodeError::LengthExceedsInput.into(),
        ),
        (
            "Decode::CountExceedsInput",
            DecodeError::CountExceedsInput.into(),
        ),
        (
            "Decode::InvalidValue",
            DecodeError::InvalidValue { field: "profile" }.into(),
        ),
        (
            "UnsupportedAlgorithm",
            KernelError::UnsupportedAlgorithm("md5\x1b[31m".to_owned()),
        ),
        ("NotFound", KernelError::NotFound(dummy_object_id())),
        ("Integrity", KernelError::Integrity(dummy_object_id())),
        (
            "InvalidParams",
            KernelError::InvalidParams("internal error: missing write lock"),
        ),
        ("Signature::Malformed", SigError::Malformed.into()),
        (
            "Signature::AlgorithmMismatch",
            SigError::AlgorithmMismatch.into(),
        ),
        ("Signature::KeyIdMismatch", SigError::KeyIdMismatch.into()),
        ("Signature::MlDsaFailed", SigError::MlDsaFailed.into()),
        ("Signature::EcdsaFailed", SigError::EcdsaFailed.into()),
        ("Signature::StrictFailed", SigError::StrictFailed.into()),
        (
            "ProfileMismatch",
            KernelError::ProfileMismatch {
                expected: Profile::Default,
                found: b"pqvcs-profile-strict-v1".to_vec(),
            },
        ),
        (
            "DuplicateEntry",
            KernelError::DuplicateEntry {
                entry_id: "deadbeef".to_owned(),
                existing: dummy_envelope(),
            },
        ),
        (
            "KeyState::NotYetAdded",
            KernelError::KeyState {
                key: dummy_key_id(),
                state: KeyState::NotYetAdded,
            },
        ),
        (
            "KeyState::Revoked",
            KernelError::KeyState {
                key: dummy_key_id(),
                state: KeyState::Revoked,
            },
        ),
        (
            "KeyState::Expired",
            KernelError::KeyState {
                key: dummy_key_id(),
                state: KeyState::Expired,
            },
        ),
        (
            "Delegation::NotCovered",
            DelegationError::NotCovered { reason: "path" }.into(),
        ),
        (
            "Delegation::OutsideWindow",
            DelegationError::OutsideWindow.into(),
        ),
        ("Delegation::TooLong", DelegationError::TooLong.into()),
        (
            "Delegation::BadSignature",
            DelegationError::BadSignature.into(),
        ),
        ("Delegation::Missing", DelegationError::Missing.into()),
        (
            "Proof::IndexOutOfRange",
            ProofError::IndexOutOfRange { index: 5, size: 3 }.into(),
        ),
        (
            "Proof::InvalidSizes",
            ProofError::InvalidSizes { old: 4, new: 2 }.into(),
        ),
        ("Proof::WrongLength", ProofError::WrongLength.into()),
        ("Proof::HashLength", ProofError::HashLength.into()),
        ("Proof::RootMismatch", ProofError::RootMismatch.into()),
        ("Certificate", KernelError::Certificate("expired")),
        ("Policy", KernelError::Policy("quorum not met")),
        ("BrokenChain", KernelError::BrokenChain { position: 7 }),
        ("Corrupt", KernelError::Corrupt { index: 2 }),
        (
            "AppendRollbackUncertain",
            KernelError::AppendRollbackUncertain {
                source: io::Error::other("disk full"),
                rollback: io::Error::other("fsync failed"),
            },
        ),
        ("AppendStateUncertain", KernelError::AppendStateUncertain),
        ("ProductionProfile", KernelError::ProductionProfile),
        ("SecretKey", KernelError::SecretKey("bad prefix")),
        ("Artifact::NoPins", ArtifactError::NoPins.into()),
        ("Artifact::TooLarge", ArtifactError::TooLarge.into()),
        (
            "Artifact::Malformed",
            ArtifactError::Malformed(DecodeError::Truncated).into(),
        ),
        (
            "Artifact::KeyNotPinned",
            ArtifactError::KeyNotPinned {
                signer: dummy_key_id(),
            }
            .into(),
        ),
        (
            "Artifact::ProfileMismatch",
            ArtifactError::ProfileMismatch {
                expected: Profile::Default,
                found: Profile::Strict,
            }
            .into(),
        ),
        (
            "Artifact::UnsupportedInThisBuild",
            ArtifactError::UnsupportedInThisBuild {
                alg: SigAlgorithm::CompositeMlDsa87EcdsaP384,
            }
            .into(),
        ),
        (
            "Artifact::BadSignature",
            ArtifactError::BadSignature(SigError::MlDsaFailed).into(),
        ),
        (
            "Artifact::LengthMismatch",
            ArtifactError::LengthMismatch {
                statement: 10,
                artifact: 12,
            }
            .into(),
        ),
        (
            "Artifact::DigestMismatch",
            ArtifactError::DigestMismatch.into(),
        ),
        ("Artifact::NameMismatch", ArtifactError::NameMismatch.into()),
        ("Artifact::RepoMismatch", ArtifactError::RepoMismatch.into()),
        (
            "Artifact::RevisionMismatch",
            ArtifactError::RevisionMismatch.into(),
        ),
        ("Artifact::TagMismatch", ArtifactError::TagMismatch.into()),
        ("Artifact::RunMismatch", ArtifactError::RunMismatch.into()),
        (
            "Artifact::DigestNotPinned",
            ArtifactError::DigestNotPinned.into(),
        ),
        (
            "Artifact::Io",
            ArtifactError::Io(io::Error::from(ErrorKind::NotFound)).into(),
        ),
        ("ContextUnavailable", KernelError::ContextUnavailable),
        (
            "Io",
            KernelError::Io(io::Error::from(ErrorKind::PermissionDenied)),
        ),
    ];

    for (label, err) in kernel_errors {
        let cli_err = CliError::Kernel(err);
        let diag = cli_err.diagnostic();
        assert_plain_user_diagnostic(label, &diag, true);
    }
}

#[test]
fn every_keystore_error_variant_maps_to_plain_language_and_ord_key_dir() {
    let errors: Vec<(&str, KeyStoreError, bool)> = vec![
        ("NoLocation", KeyStoreError::NoLocation, true),
        (
            "Unreadable",
            KeyStoreError::Unreadable {
                entry: "device-key-default".to_owned(),
                source: io::Error::from(ErrorKind::PermissionDenied),
            },
            true,
        ),
        (
            "Damaged",
            KeyStoreError::Damaged {
                entry: "device-key-default".to_owned(),
            },
            false,
        ),
        (
            "Permissions",
            KeyStoreError::Permissions {
                path: PathBuf::from("/tmp/keys\x1b[31m\n/device-key"),
            },
            false,
        ),
        (
            "WrongOwner",
            KeyStoreError::WrongOwner {
                path: PathBuf::from("/tmp/keys/device-key"),
            },
            true,
        ),
        (
            "Kernel",
            KeyStoreError::Kernel(KernelError::ContextUnavailable),
            false,
        ),
        (
            "Io",
            KeyStoreError::Io {
                path: PathBuf::from("/tmp/keys"),
                source: io::Error::from(ErrorKind::NotFound),
            },
            true,
        ),
        (
            "NoAtomicCreate",
            KeyStoreError::NoAtomicCreate {
                entry: "device-key-default".to_owned(),
                dir: PathBuf::from("/mnt/fat"),
                source: io::Error::other("unsupported"),
            },
            true,
        ),
        (
            "PublicationUncertain",
            KeyStoreError::PublicationUncertain {
                entry: "device-key-default".to_owned(),
                dir: PathBuf::from("/tmp/keys"),
                source: io::Error::other("fsync error"),
            },
            true,
        ),
        (
            "Backend",
            KeyStoreError::Backend {
                backend: "pkcs11",
                reason: "token locked\x1b[31m\nretry".to_owned(),
            },
            false,
        ),
    ];

    for (label, err, expects_ord_key_dir) in errors {
        let cli_err = CliError::KeyStore(err);
        let diag = cli_err.diagnostic();
        assert_plain_user_diagnostic(label, &diag, true);
        if expects_ord_key_dir {
            assert!(
                diag.hint.as_deref().unwrap_or("").contains("ORD_KEY_DIR"),
                "{label} hint should mention ORD_KEY_DIR: {:?}",
                diag.hint
            );
        }
    }
}

#[test]
fn dead_end_cli_errors_include_actionable_next_command_hints() {
    let cases: Vec<(&str, CliError, &str)> = vec![
        ("NoRepository", CliError::NoRepository, "ord init"),
        (
            "Config",
            CliError::Config {
                key: "profile".to_owned(),
                value: "bad".to_owned(),
            },
            "ord config path",
        ),
        (
            "ConfigUnknownKey",
            CliError::ConfigUnknownKey("bad.key".to_owned()),
            "ord config list",
        ),
        (
            "Locked",
            CliError::Locked {
                waited: Duration::from_millis(250),
                holder_pid: Some(4242),
                holder_command: Some("save".to_owned()),
                holder_timestamp: Some(1_735_030_000),
            },
            ".ord/lock",
        ),
        (
            "Workspace",
            CliError::Workspace("workspace 'ws' already exists".to_owned()),
            "ord workspace list",
        ),
        (
            "StaleWorkspace",
            CliError::StaleWorkspace {
                workspace: "ws".to_owned(),
            },
            "ord workspace update-stale",
        ),
        (
            "WorkspaceForgotten",
            CliError::WorkspaceForgotten("ws".to_owned()),
            "ord workspace list",
        ),
        ("NothingToSave", CliError::NothingToSave, "ord status"),
        (
            "ProofNothingToCapture",
            CliError::ProofNothingToCapture,
            "ord status",
        ),
        ("NothingToUndo", CliError::NothingToUndo, "ord op log"),
        ("NothingToRedo", CliError::NothingToRedo, "ord op log"),
        (
            "PathNotFound",
            CliError::PathNotFound(b"missing.txt".to_vec()),
            "ord status",
        ),
        (
            "UnknownRevision",
            CliError::UnknownRevision("typo".to_owned()),
            "ord log",
        ),
        (
            "UnknownRun",
            CliError::UnknownRun("deadbeef".to_owned()),
            "ord agent list",
        ),
        (
            "UntrustedSigner",
            CliError::UntrustedSigner {
                key_ids: vec!["0123abcd".to_owned()],
            },
            "ord key trust 0123abcd",
        ),
        ("AgentWindow", CliError::AgentWindow, "ord agent"),
        (
            "UnknownAgentProfile",
            CliError::UnknownAgentProfile("missing".to_owned()),
            "ord agent policy",
        ),
        (
            "Io",
            CliError::Io {
                path: PathBuf::from("file.txt"),
                source: io::Error::from(ErrorKind::PermissionDenied),
            },
            "permissions",
        ),
    ];

    for (label, err, expected_hint) in cases {
        let diag = err.diagnostic();
        assert_plain_user_diagnostic(label, &diag, true);
        assert!(
            diag.hint.as_deref().unwrap_or("").contains(expected_hint),
            "{label}: expected hint containing {expected_hint:?}, got {:?}",
            diag.hint
        );
        let rendered = diag.render_terminal();
        assert!(rendered.starts_with("ord: "), "{rendered}");
        assert!(rendered.contains("\nhint: "), "{rendered}");
    }
}

#[test]
fn control_characters_are_escaped_in_summary_and_hint() {
    let err = CliError::PathNotChangedByRun {
        path: b"src/app\x1b[31m\n.rs".to_vec(),
        run: "run\x1b[32m\n1".to_owned(),
    };
    let diag = err.diagnostic();
    assert_plain_user_diagnostic("PathNotChangedByRun", &diag, true);
    assert!(diag.summary.contains("\\x1b[31m\\x0a"), "{}", diag.summary);
    assert!(
        diag.hint
            .as_deref()
            .unwrap_or("")
            .contains("\\x1b[32m\\x0a"),
        "{:?}",
        diag.hint
    );

    let recorded = CliError::RecordedThenFailed {
        op: "op\x1b[31m\n".to_owned(),
        source: Box::new(CliError::Kernel(KernelError::ProfileMismatch {
            expected: Profile::Strict,
            found: b"bad\x1b[0m\n".to_vec(),
        })),
    };
    let rec_diag = recorded.diagnostic();
    assert_plain_user_diagnostic("RecordedThenFailed", &rec_diag, true);
    assert!(rec_diag.summary.contains("strict"), "{}", rec_diag.summary);
    assert!(
        rec_diag.hint.as_deref().unwrap_or("").contains("ord undo"),
        "{:?}",
        rec_diag.hint
    );
}

#[test]
fn terminal_rendering_omits_hint_line_when_hint_is_none() {
    let diag = CliError::ProofCreate {
        output: String::new(),
        exit_code: 3,
        to_stderr: false,
    }
    .diagnostic();
    assert_eq!(diag.hint, None);
    assert_eq!(diag.render_terminal(), "ord: proof creation failed");
}

#[test]
fn every_direct_cli_error_variant_produces_plain_user_language() {
    let cases: Vec<(&str, CliError, bool)> = vec![
        ("NoRepository", CliError::NoRepository, true),
        (
            "RepositoryExists",
            CliError::RepositoryExists(PathBuf::from("/tmp/my repo/.ord")),
            true,
        ),
        (
            "Config",
            CliError::Config {
                key: "profile".to_owned(),
                value: "invalid".to_owned(),
            },
            true,
        ),
        (
            "ConfigUnknownKey",
            CliError::ConfigUnknownKey("unknown.key".to_owned()),
            true,
        ),
        (
            "ConfigImmutable",
            CliError::ConfigImmutable {
                key: "profile",
                reason: "fixed at init",
            },
            true,
        ),
        (
            "Locked",
            CliError::Locked {
                waited: Duration::from_millis(500),
                holder_pid: Some(4242),
                holder_command: Some("save\x1b[31m\n".to_owned()),
                holder_timestamp: Some(1_735_030_000),
            },
            true,
        ),
        (
            "Workspace",
            CliError::Workspace("workspace 'ws' already exists".to_owned()),
            true,
        ),
        (
            "StaleWorkspace",
            CliError::StaleWorkspace {
                workspace: "ws".to_owned(),
            },
            true,
        ),
        (
            "WorkspaceForgotten",
            CliError::WorkspaceForgotten("ws".to_owned()),
            true,
        ),
        (
            "Kernel",
            CliError::Kernel(KernelError::AppendStateUncertain),
            true,
        ),
        (
            "KeyStore",
            CliError::KeyStore(KeyStoreError::NoLocation),
            true,
        ),
        (
            "KeyStoreInWorkingCopy",
            CliError::KeyStoreInWorkingCopy {
                key_dir: "repo/.keys".to_owned(),
                repo_root: "repo".to_owned(),
                guidance: "set ORD_KEY_DIR to a private directory outside the repository"
                    .to_owned(),
            },
            true,
        ),
        ("NothingToSave", CliError::NothingToSave, true),
        (
            "ProofNothingToCapture",
            CliError::ProofNothingToCapture,
            true,
        ),
        ("AgentNoVerify", CliError::AgentNoVerify, true),
        ("AgentGcForce", CliError::AgentGcForce, true),
        (
            "GcBlocked",
            CliError::GcBlocked("gc refused: found 1 blocking orphan item(s)".to_owned()),
            true,
        ),
        (
            "HookFailed",
            CliError::HookFailed {
                stage: "pre-save".to_owned(),
                hook: "pre-save".to_owned(),
                reason: "exited with status 1".to_owned(),
            },
            true,
        ),
        ("Proof", CliError::Proof("missing target".to_owned()), true),
        ("NothingToUndo", CliError::NothingToUndo, true),
        ("NothingToRedo", CliError::NothingToRedo, true),
        (
            "PathNotFound",
            CliError::PathNotFound(b"missing.rs".to_vec()),
            true,
        ),
        (
            "RestoreFromWorkingCopy",
            CliError::RestoreFromWorkingCopy,
            true,
        ),
        (
            "PathConflicted",
            CliError::PathConflicted(b"conflict.rs".to_vec()),
            true,
        ),
        (
            "BinaryFile",
            CliError::BinaryFile(b"image.png".to_vec()),
            true,
        ),
        (
            "UnknownRevision",
            CliError::UnknownRevision("nope".to_owned()),
            true,
        ),
        (
            "InvalidPattern",
            CliError::InvalidPattern("unclosed bracket".to_owned()),
            true,
        ),
        (
            "InvalidRevset",
            CliError::InvalidRevset("unexpected token".to_owned()),
            true,
        ),
        (
            "InvalidTemplate",
            CliError::InvalidTemplate("unknown placeholder 'chng'".to_owned()),
            true,
        ),
        (
            "AmbiguousRevision",
            CliError::AmbiguousRevision {
                prefix: "ab".to_owned(),
                candidates: vec!["ab12".to_owned(), "ab34".to_owned()],
            },
            true,
        ),
        (
            "UnknownRun",
            CliError::UnknownRun("deadbeef".to_owned()),
            true,
        ),
        (
            "PathNotChangedByRun",
            CliError::PathNotChangedByRun {
                path: b"file.txt".to_vec(),
                run: "abcd1234".to_owned(),
            },
            true,
        ),
        (
            "UndoRunExistingConflict",
            CliError::UndoRunExistingConflict {
                path: "src/lib.rs".to_owned(),
            },
            true,
        ),
        (
            "PathNotChangedByRevision",
            CliError::PathNotChangedByRevision {
                path: b"file.txt".to_vec(),
                revision: "@-".to_owned(),
            },
            true,
        ),
        (
            "UndoRevisionExistingConflict",
            CliError::UndoRevisionExistingConflict {
                path: "src/lib.rs".to_owned(),
            },
            true,
        ),
        (
            "UndoRevision",
            CliError::UndoRevision("revision has multiple parents".to_owned()),
            true,
        ),
        (
            "NotConflicted",
            CliError::NotConflicted {
                path: "src/main.rs".to_owned(),
                conflicted: vec!["src/lib.rs".to_owned()],
            },
            true,
        ),
        ("Resolve", CliError::Resolve("bad side".to_owned()), true),
        (
            "Integrate",
            CliError::Integrate("rebase conflict".to_owned()),
            true,
        ),
        ("Apply", CliError::Apply("corrupt patch".to_owned()), true),
        (
            "Editor",
            CliError::Editor("editor exited 1".to_owned()),
            true,
        ),
        ("Tag", CliError::Tag("invalid tag name".to_owned()), true),
        (
            "Branch",
            CliError::Branch("branch 'main' already exists".to_owned()),
            true,
        ),
        (
            "Switch",
            CliError::Switch("switch requires a target branch name".to_owned()),
            true,
        ),
        (
            "Shelve",
            CliError::Shelve("nothing to shelve".to_owned()),
            true,
        ),
        ("Key", CliError::Key("unknown key id".to_owned()), true),
        (
            "UntrustedSigner",
            CliError::UntrustedSigner {
                key_ids: vec!["0123".to_owned(), "4567".to_owned()],
            },
            true,
        ),
        (
            "Rehearse",
            CliError::Rehearse("unknown mode".to_owned()),
            true,
        ),
        (
            "AgentEnv",
            CliError::AgentEnv("ORD_AGENT_RUN is set without ORD_AGENT_KEY"),
            true,
        ),
        ("DeadRunRecovery", CliError::DeadRunRecovery, true),
        ("AgentWindow", CliError::AgentWindow, true),
        (
            "AgentScopeViolation",
            CliError::AgentScopeViolation {
                paths: vec!["Cargo.toml".to_owned()],
                allow_patterns: vec!["src/**".to_owned()],
                deny_patterns: vec!["src/secret/**".to_owned()],
            },
            true,
        ),
        (
            "BadAgentArgs",
            CliError::BadAgentArgs("missing command"),
            true,
        ),
        (
            "UnknownAgentProfile",
            CliError::UnknownAgentProfile("dev".to_owned()),
            true,
        ),
        ("NeedsYes", CliError::NeedsYes, true),
        (
            "Verify",
            CliError::Verify {
                position: 3,
                reason: "bad signature".to_owned(),
            },
            true,
        ),
        (
            "ProofShowInvalid",
            CliError::ProofShowInvalid("truncated json".to_owned()),
            true,
        ),
        (
            "RecordedThenFailed",
            CliError::RecordedThenFailed {
                op: "sha384:abcdef".to_owned(),
                source: Box::new(CliError::Io {
                    path: PathBuf::from("file.txt"),
                    source: io::Error::from(ErrorKind::NotFound),
                }),
            },
            true,
        ),
        (
            "Git",
            CliError::Git {
                command: "git update-ref".to_owned(),
                status: Some(1),
                stderr: "cannot lock ref".to_owned(),
            },
            true,
        ),
        (
            "GitOwnershipRefused",
            CliError::GitOwnershipRefused("dubious ownership".to_owned()),
            true,
        ),
        ("GitData", CliError::GitData("invalid ref"), true),
        ("GitBusy", CliError::GitBusy, true),
        ("GitInProgress", CliError::GitInProgress("rebase"), true),
        (
            "NotColocatable",
            CliError::NotColocatable("bare repository"),
            true,
        ),
        ("NotColocated", CliError::NotColocated, true),
        (
            "HostedEnrollment",
            CliError::HostedEnrollment("invalid token".to_owned()),
            true,
        ),
        (
            "Io",
            CliError::Io {
                path: PathBuf::from("file.txt"),
                source: io::Error::from(ErrorKind::NotFound),
            },
            true,
        ),
        (
            "ProofCreate",
            CliError::ProofCreate {
                output: String::new(),
                exit_code: 3,
                to_stderr: false,
            },
            false,
        ),
        (
            "ProofVerify",
            CliError::ProofVerify {
                output: "{}".to_owned(),
                exit_code: 4,
                to_stderr: false,
            },
            false,
        ),
        (
            "JsonUnsupported",
            CliError::JsonUnsupported {
                command: "file show",
            },
            true,
        ),
        (
            "RehearseExit",
            CliError::RehearseExit { exit_code: 2 },
            false,
        ),
        ("DoctorExit", CliError::DoctorExit { exit_code: 1 }, false),
    ];

    assert_eq!(cases.len(), 72);
    for (label, err, require_hint) in cases {
        let diag = err.diagnostic();
        assert_plain_user_diagnostic(label, &diag, require_hint);
    }
}

#[test]
fn path_conflicted_diagnostic_shell_quotes_escaped_path_in_hint() {
    let plain = CliError::PathConflicted(b"conflict.txt".to_vec()).diagnostic();
    assert_eq!(plain.summary, "path is conflicted: conflict.txt");
    assert_eq!(
        plain.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> conflict.txt` to inspect conflict sides"
        )
    );

    let spaced = CliError::PathConflicted(b"dir/my file.txt".to_vec()).diagnostic();
    assert_eq!(spaced.summary, "path is conflicted: dir/my file.txt");
    assert_eq!(
        spaced.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> 'dir/my file.txt'` to inspect conflict sides"
        )
    );

    let hostile = CliError::PathConflicted(b"src/app\x1b[31m\n.rs".to_vec()).diagnostic();
    assert_eq!(
        hostile.summary,
        "path is conflicted: src/app\\x1b[31m\\x0a.rs"
    );
    assert_eq!(
        hostile.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> 'src/app\\x1b[31m\\x0a.rs'` to inspect conflict sides"
        )
    );
    assert!(!hostile.render_terminal().contains('\x1b'));
}

#[test]
fn locked_diagnostic_explains_automatic_os_lock_release_and_never_suggests_stale_lock() {
    let with_holder = CliError::Locked {
        waited: Duration::from_millis(250),
        holder_pid: Some(4242),
        holder_command: Some("save".to_owned()),
        holder_timestamp: Some(1_735_030_000),
    }
    .diagnostic();
    let hint = with_holder.hint.as_deref().expect("locked hint");
    assert!(
        hint.contains("OS file locks release automatically"),
        "{hint}"
    );
    assert!(hint.contains("do not delete '.ord/lock'"), "{hint}");
    assert!(hint.contains("pid 4242"), "{hint}");
    assert!(hint.contains("--lock-timeout"), "{hint}");
    assert!(!hint.to_ascii_lowercase().contains("stale"), "{hint}");
    assert!(!hint.to_ascii_lowercase().contains("remove"), "{hint}");

    let without_holder = CliError::Locked {
        waited: Duration::from_millis(250),
        holder_pid: None,
        holder_command: None,
        holder_timestamp: None,
    }
    .diagnostic();
    let bare_hint = without_holder.hint.as_deref().expect("locked hint");
    assert!(
        bare_hint.contains("OS file locks release automatically"),
        "{bare_hint}"
    );
    assert!(
        bare_hint.contains("do not delete '.ord/lock'"),
        "{bare_hint}"
    );
    assert!(bare_hint.contains("--lock-timeout"), "{bare_hint}");
    assert!(
        !bare_hint.to_ascii_lowercase().contains("stale"),
        "{bare_hint}"
    );
    assert!(
        !bare_hint.to_ascii_lowercase().contains("remove"),
        "{bare_hint}"
    );
}

#[test]
fn config_error_diagnostic_does_not_recommend_config_list() {
    let diag = CliError::Config {
        key: "profile".to_owned(),
        value: "corrupt".to_owned(),
    }
    .diagnostic();
    let hint = diag.hint.as_deref().expect("Config error should have hint");
    assert!(
        !hint.contains("ord config list"),
        "Config error hint must not suggest failing 'ord config list': {hint}"
    );
    assert!(
        hint.contains(".ord/config"),
        "Config error hint should mention '.ord/config': {hint}"
    );
    assert!(
        hint.contains("ord config path"),
        "Config error hint should mention 'ord config path': {hint}"
    );
}
