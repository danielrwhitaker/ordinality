//! Shared hosted-scope, archive, and CLI runner helpers for M6/M7 `pqvcs-server-sim` tests.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Output};

use pqvcs_wire::hosted_enrollment::{HostedGrant, HostedRepositoryIdentity, HostedScope};

pub fn repository(repo: u8) -> HostedRepositoryIdentity {
    HostedRepositoryIdentity::new(
        [repo; 16],
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-strict-v1".to_vec(),
    )
    .unwrap()
}

pub fn scope(team: u8, repo: u8) -> HostedScope {
    HostedScope::new(
        [team; 16],
        repository(repo),
        [team.wrapping_add(30); 16],
        [repo.wrapping_add(60); 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap()
}

pub fn admin_grants() -> BTreeSet<HostedGrant> {
    BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ])
}

pub fn run_git(work: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(work)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn ord_in(ord_bin: &Path, work: &Path, keys: &Path, sign_keys: &Path, args: &[&str]) -> Output {
    Command::new(ord_bin)
        .args(args)
        .current_dir(work)
        .env("PQVCS_KEY_DIR", keys)
        .env("PQVCS_SIGN_KEY_DIR", sign_keys)
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .output()
        .unwrap()
}

pub fn python_executable() -> String {
    std::env::var("PYTHON").unwrap_or_else(|_| {
        if cfg!(windows) {
            "python".to_owned()
        } else {
            "python3".to_owned()
        }
    })
}

fn flip_id(mut id: [u8; 16]) -> [u8; 16] {
    id[0] ^= 0x80;
    id
}

pub fn beta_scope(proof_bytes: &[u8]) -> HostedScope {
    let mut scope = crate::m6_signed_proof::scope_from_proof([3; 16], proof_bytes);
    scope.repository.repository_id = flip_id(scope.repository.repository_id);
    scope.authority_journal_id = flip_id(scope.authority_journal_id);
    scope.target_log_id = flip_id(scope.target_log_id);
    scope.target = b"refs/heads/beta".to_vec();
    scope
}
