//! Output planning, claim construction, partial-batch reporting, and shell
//! quoting helpers for `sign`.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel_primitives::artifact::{Claims, VerifyOptions};
use pqvcs_kernel_primitives::clock::{Clock, SystemClock};

use crate::error::ToolError;
use crate::sign::{BatchPlan, Plan, SignArgs, SIGNATURE_SUFFIX};

/// Lists the signed, uncertain and unsigned inputs on standard error
/// (Requirement 8.8). An uncertain input's signature file exists but cannot
/// be reported as either durably signed or safely unpublished.
pub(crate) fn report_partial(signed: &[&Path], uncertain: &[&Path], not_signed: &[&Path]) {
    let mut text = String::from("signed:");
    if signed.is_empty() {
        text.push_str(" none");
    }
    for p in signed {
        text.push_str(&format!("\n  {}", p.display()));
    }
    if !uncertain.is_empty() {
        text.push_str("\npublished but durability uncertain:");
        for p in uncertain {
            text.push_str(&format!("\n  {}", p.display()));
        }
    }
    text.push_str("\nnot signed:");
    for p in not_signed {
        text.push_str(&format!("\n  {}", p.display()));
    }
    errln!("{text}");
}

/// Computes every output path and checks them before anything is written
/// (Requirement 8.4).
pub(crate) fn plan<'a>(
    args: &'a SignArgs,
    input_sizes: &[u64],
) -> Result<Vec<BatchPlan<'a>>, ToolError> {
    let mut plans = Vec::with_capacity(args.files.len());
    // Canonical forms, so `a` and `./a` are seen as one path.
    let mut seen_outputs: HashSet<PathBuf> = HashSet::with_capacity(args.files.len());
    let mut inputs: HashSet<PathBuf> = HashSet::with_capacity(args.files.len());
    for input in &args.files {
        inputs.insert(fs::canonicalize(input).map_err(|source| io_error(input, source))?);
    }
    let canonical_out_dir = match &args.out_dir {
        Some(d) if !args.files.is_empty() => {
            Some(fs::canonicalize(d).map_err(|source| io_error(d, source))?)
        }
        _ => None,
    };
    let mut canonical_dirs: HashMap<PathBuf, PathBuf> = HashMap::new();
    for (idx, input) in args.files.iter().enumerate() {
        let file_name = input
            .file_name()
            .ok_or_else(|| ToolError::NotRegularFile(input.clone()))?;
        let mut out_name = OsString::from(file_name);
        out_name.push(SIGNATURE_SUFFIX);
        let (dir, out) = match (&args.out_dir, input.parent()) {
            (Some(d), _) => (d.clone(), d.join(&out_name)),
            (None, Some(p)) if !p.as_os_str().is_empty() => (p.to_path_buf(), p.join(&out_name)),
            (None, _) => (PathBuf::from("."), PathBuf::from(&out_name)),
        };
        // shortcut: on case-insensitive filesystems `A` and `a` aren't seen
        // as colliding here; the no-replace move still refuses the second.
        let canonical_dir = if let Some(out_dir) = &canonical_out_dir {
            out_dir.clone()
        } else if let Some(cached) = canonical_dirs.get(&dir) {
            cached.clone()
        } else {
            let canonical = fs::canonicalize(&dir).map_err(|source| io_error(&dir, source))?;
            canonical_dirs.insert(dir.clone(), canonical.clone());
            canonical
        };
        let canonical_out = canonical_dir.join(&out_name);
        if inputs.contains(&canonical_out) || !seen_outputs.insert(canonical_out) {
            return Err(ToolError::OutputCollision(out));
        }
        let name = match &args.name {
            Some(n) => n.as_bytes().to_vec(),
            None => name_bytes(file_name),
        };
        plans.push(BatchPlan {
            plan: Plan {
                input,
                name,
                dir,
                out,
            },
            canonical_dir,
            size: input_sizes.get(idx).copied().unwrap_or(0),
        });
    }
    if !args.force
        && let Some(bp) = plans
            .iter()
            .find(|bp| fs::symlink_metadata(&bp.plan.out).is_ok())
    {
        return Err(ToolError::OutputExists(bp.plan.out.clone()));
    }
    Ok(plans)
}

/// A file name's bytes, as the artifact name claim and as `verify` expects it.
pub(crate) fn name_bytes(file_name: &OsStr) -> Vec<u8> {
    file_name.as_encoded_bytes().to_vec()
}

pub(crate) fn build_claims(p: &Plan<'_>, args: &SignArgs) -> Claims {
    let mut claims = Claims::new(SystemClock.now()).with_name(p.name.clone());
    if let Some(v) = &args.repo {
        claims = claims.with_source_repository(v.as_bytes());
    }
    if let Some(v) = &args.revision {
        claims = claims.with_source_revision(v.as_bytes());
    }
    if let Some(v) = &args.tag {
        claims = claims.with_release_tag(v.as_bytes());
    }
    if let Some(v) = &args.run {
        claims = claims.with_ci_run(v.as_bytes());
    }
    claims
}

pub(crate) fn verify_options<'a>(
    p: &'a Plan<'a>,
    args: &'a SignArgs,
    pins: &'a [pqvcs_kernel_primitives::crypto::KeyId],
) -> VerifyOptions<'a> {
    fn non_empty(v: &Option<String>) -> Option<&[u8]> {
        v.as_deref().map(str::as_bytes).filter(|b| !b.is_empty())
    }
    VerifyOptions {
        pins,
        profile: None,
        digest_pin: None,
        expected_name: &p.name,
        expected_repo: non_empty(&args.repo),
        expected_revision: non_empty(&args.revision),
        expected_tag: non_empty(&args.tag),
        expected_run: non_empty(&args.run),
    }
}

pub(crate) fn io_error(path: &Path, source: io::Error) -> ToolError {
    ToolError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Quotes `s` for a POSIX shell: unchanged if it has only safe characters,
/// otherwise in single quotes with each `'` written as `'\''`.
pub(crate) fn shell_quote(s: &str) -> String {
    let safe = !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
                )
        });
    if safe {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting() {
        assert_eq!(shell_quote("v1.0"), "v1.0");
        assert_eq!(
            shell_quote("dist/app-1.0.tar.gz.pqsig"),
            "dist/app-1.0.tar.gz.pqsig"
        );
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("$(rm -rf /)"), "'$(rm -rf /)'");
    }
}
