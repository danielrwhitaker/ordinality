//! `sign`: writes one Signature_File per input (Requirement 8). Task 5.3.
//!
//! 1. Choose the key, then check that every input is a regular file
//!    (Requirement 5.6).
//! 2. Compute every output path and refuse, before writing anything, if one
//!    exists without `--force` or two outputs collide (Requirement 8.4).
//! 3. Per file: digest, Claims, sign, write to a `create_new` temporary file
//!    in the output directory, `sync_all`, verify the written bytes against
//!    the artifact with the signing Key_ID as the only pin (Requirement 8.6),
//!    then move into place (Requirement 8.5): with a hard link without
//!    `--force`, so a file that appeared after step 2 is never replaced, and
//!    with `rename` with `--force`. The output directory is then flushed.
//!    A failure before the move means publication did not occur; a move or
//!    link error means no new publication; a directory-flush error after a
//!    successful move or link is [`ToolError::PublicationUncertain`]. Other
//!    failures remove the temporary file, so no partial or unverified `.pqsig`
//!    is left. Windows has no portable directory fsync, so durability there
//!    remains the platform's best effort.
//! 4. Print one block per file and, with `--tag`, the upload command
//!    (Requirements 8.7, 8.9). On a failure, stop and list what was signed
//!    and what was not (Requirement 8.8).

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Seek, Write};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use pqvcs_kernel::artifact::{
    read_signature_file, verify_artifact, ArtifactDigest, Claims, SignatureFile, VerifyOptions,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, Json};
use crate::keys::{
    create_temp, profile_name, select_key_with_env_and_mode, sync_dir, ProfileArg, SelectedKey,
};
use crate::output::{self, BatchOut, OutputMode};
use crate::regular_file::open_regular_file;

/// The Signature_File suffix (Requirement 7.3).
pub const SIGNATURE_SUFFIX: &str = ".pqsig";

/// A `--hash` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HashArg {
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl From<HashArg> for HashAlgorithm {
    fn from(h: HashArg) -> Self {
        match h {
            HashArg::Sha384 => HashAlgorithm::Sha384,
            HashArg::Sha512 => HashAlgorithm::Sha512,
        }
    }
}

/// Flags for `pqvcs-sign sign`.
#[derive(Debug, Args)]
pub struct SignArgs {
    /// The files to sign.
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,
    /// Write the .pqsig files here instead of next to each file.
    #[arg(long, value_name = "D")]
    pub out_dir: Option<PathBuf>,
    /// The artifact digest's hash algorithm.
    #[arg(long, value_enum, value_name = "ALG", default_value = "sha384")]
    pub hash: HashArg,
    /// The artifact name to sign, instead of the file name (one input only).
    #[arg(long, value_name = "N")]
    pub name: Option<String>,
    /// Source repository claim.
    #[arg(long, value_name = "R")]
    pub repo: Option<String>,
    /// Source revision claim.
    #[arg(long, value_name = "V")]
    pub revision: Option<String>,
    /// Release tag claim.
    #[arg(long, value_name = "T")]
    pub tag: Option<String>,
    /// CI run claim.
    #[arg(long, value_name = "U")]
    pub run: Option<String>,
    /// Replace existing .pqsig files.
    #[arg(long)]
    pub force: bool,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// One input and where its Signature_File goes.
struct Plan<'a> {
    input: &'a Path,
    /// The artifact name to sign.
    name: Vec<u8>,
    /// The output directory.
    dir: PathBuf,
    /// `<dir>/<file name>.pqsig`.
    out: PathBuf,
}

/// `pqvcs-sign sign`: signs each file (Requirement 8).
pub fn sign(args: &SignArgs) -> Result<(), ToolError> {
    sign_with_mode(args, OutputMode::Human)
}

/// Like [`sign`], formatting output according to `mode`.
pub fn sign_with_mode(args: &SignArgs, mode: OutputMode) -> Result<(), ToolError> {
    sign_with_env_and_mode(args, |name| std::env::var_os(name), mode).map(|_| ())
}

/// Like [`sign`], but reads environment variables from `env` and returns the
/// selected key so tests can run in-process without spawning the binary.
pub fn sign_with_env(
    args: &SignArgs,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<SelectedKey, ToolError> {
    sign_with_env_and_mode(args, env, OutputMode::Human)
}

/// Like [`sign_with_env`], formatting output according to `mode`.
pub fn sign_with_env_and_mode(
    args: &SignArgs,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKey, ToolError> {
    if args.name.is_some() && args.files.len() != 1 {
        clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "--name can be used only with one file\n",
        )
        .exit();
    }
    let selected = select_key_with_env_and_mode(
        args.key_file.as_deref(),
        args.profile.map(Profile::from),
        env,
        mode,
    )?;
    let key = &selected.pair;
    for input in &args.files {
        match open_regular_file(input) {
            Ok(_) => {}
            Err(ToolError::Io { source, .. })
                if source.kind() == io::ErrorKind::PermissionDenied =>
            {
                let meta = fs::metadata(input).map_err(|source| io_error(input, source))?;
                if !meta.is_file() {
                    return Err(ToolError::NotRegularFile(input.clone()));
                }
            }
            Err(e) => return Err(e),
        }
    }
    let plans = plan(args)?;

    let mut signed: Vec<&Path> = Vec::new();
    let mut uncertain: Vec<&Path> = Vec::new();
    let mut signatures: Vec<&Path> = Vec::new();
    let mut json_files: Vec<Json> = Vec::new();
    // A closed standard output stops the printing, never the signing.
    let mut out = BatchOut::default();
    let key_id_hex = hex::encode(key.key_id().as_bytes());
    for (i, p) in plans.iter().enumerate() {
        match sign_one(p, key, args) {
            Ok(digest) => {
                match mode {
                    OutputMode::Human => {
                        out.line(format_args!("signed {}", p.input.display()));
                        out.line(format_args!("  digest {digest}"));
                        out.line(format_args!("  key {key_id_hex}"));
                        out.line(format_args!("  signature {}", p.out.display()));
                    }
                    OutputMode::Json => {
                        json_files.push(Json::Object(vec![
                            ("file", Json::text(p.input.display().to_string())),
                            ("signature", Json::text(p.out.display().to_string())),
                            ("digest", Json::text(digest)),
                        ]));
                    }
                    OutputMode::Quiet => {}
                }
                signed.push(p.input);
                signatures.push(&p.out);
            }
            Err(e) => {
                let not_signed = if matches!(e, ToolError::PublicationUncertain { .. }) {
                    uncertain.push(p.input);
                    plans.get(i.saturating_add(1)..).unwrap_or_default()
                } else {
                    plans.get(i..).unwrap_or_default()
                };
                if mode.is_json() {
                    return Err(ToolError::BatchSign {
                        failed: p.input.to_path_buf(),
                        source: Box::new(e),
                        signed: signed.into_iter().map(Path::to_path_buf).collect(),
                        uncertain: uncertain.into_iter().map(Path::to_path_buf).collect(),
                        not_signed: not_signed
                            .iter()
                            .map(|plan| plan.input.to_path_buf())
                            .collect(),
                    });
                }
                errln!("pqvcs-sign: could not sign {}", p.input.display());
                report_partial(&signed, &uncertain, not_signed);
                return Err(e);
            }
        }
    }
    let upload_command = args.tag.as_ref().map(|tag| {
        let mut command = String::from("gh release upload -- ");
        command.push_str(&shell_quote(tag));
        for sig in &signatures {
            command.push(' ');
            command.push_str(&shell_quote(&sig.to_string_lossy()));
        }
        command
    });
    match mode {
        OutputMode::Human => {
            if let Some(command) = &upload_command {
                out.line(format_args!(
                    "Attach the signatures to the release with:\n  {command}"
                ));
            }
            out.finish()?;
        }
        OutputMode::Quiet => {}
        OutputMode::Json => {
            let data = Json::Object(vec![
                ("key_id", Json::text(key_id_hex)),
                ("profile", Json::text(profile_name(key.profile()))),
                ("algorithm", Json::text(escape(key.alg().id()))),
                ("files", Json::Array(json_files)),
                ("upload_command", Json::opt_text(upload_command)),
            ]);
            output::write_raw_out(&json::success("sign", data))?;
        }
    }
    Ok(selected)
}

/// Lists the signed, uncertain and unsigned inputs on standard error
/// (Requirement 8.8). An uncertain input's signature file exists but cannot
/// be reported as either durably signed or safely unpublished.
fn report_partial(signed: &[&Path], uncertain: &[&Path], not_signed: &[Plan<'_>]) {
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
        text.push_str(&format!("\n  {}", p.input.display()));
    }
    errln!("{text}");
}

/// Computes every output path and checks them before anything is written
/// (Requirement 8.4).
fn plan(args: &SignArgs) -> Result<Vec<Plan<'_>>, ToolError> {
    let mut plans = Vec::with_capacity(args.files.len());
    // Canonical forms, so `a` and `./a` are seen as one path.
    let mut seen_outputs: Vec<PathBuf> = Vec::new();
    let mut inputs: Vec<PathBuf> = Vec::new();
    for input in &args.files {
        inputs.push(fs::canonicalize(input).map_err(|source| io_error(input, source))?);
    }
    for input in &args.files {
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
        let canonical_out = fs::canonicalize(&dir)
            .map_err(|source| io_error(&dir, source))?
            .join(&out_name);
        if seen_outputs.contains(&canonical_out) || inputs.contains(&canonical_out) {
            return Err(ToolError::OutputCollision(out));
        }
        seen_outputs.push(canonical_out);
        let name = match &args.name {
            Some(n) => n.as_bytes().to_vec(),
            None => name_bytes(file_name),
        };
        plans.push(Plan {
            input,
            name,
            dir,
            out,
        });
    }
    if !args.force {
        if let Some(p) = plans.iter().find(|p| fs::symlink_metadata(&p.out).is_ok()) {
            return Err(ToolError::OutputExists(p.out.clone()));
        }
    }
    Ok(plans)
}

/// A file name's bytes, as the artifact name claim and as `verify` expects it.
pub fn name_bytes(file_name: &OsStr) -> Vec<u8> {
    file_name.as_encoded_bytes().to_vec()
}

/// Signs one input; returns its rendered Artifact_Digest.
fn sign_one(p: &Plan<'_>, key: &KeyPair, args: &SignArgs) -> Result<String, ToolError> {
    let mut input_file = open_regular_file(p.input)?;
    let (digest, length) =
        ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file))
            .map_err(|source| io_error(p.input, source))?;
    let rendered = digest.render();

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
    let bytes = SignatureFile::sign(key, digest, length, claims)?.encode()?;

    let mut prefix = OsString::from(".");
    prefix.push(p.out.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(&p.dir, &prefix, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    });
    // Only a file this call created is ever removed below.
    let file = file.map_err(|source| io_error(&tmp, source))?;
    let result = write_and_place(p, key, args, &bytes, &tmp, file, &mut input_file);
    // Gone after a hard link or a rename; removes what a failure left.
    let _ = fs::remove_file(&tmp);
    result.map(|()| rendered)
}

/// Writes `bytes` to `file`, the new temporary file `tmp`, verifies them,
/// and moves them to `p.out`.
fn write_and_place(
    p: &Plan<'_>,
    key: &KeyPair,
    args: &SignArgs,
    bytes: &[u8],
    tmp: &Path,
    mut file: File,
    input: &mut File,
) -> Result<(), ToolError> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_error(tmp, source))?;
    drop(file);

    // Verify the bytes as written to disk (Requirement 8.6).
    let written = read_signature_file(&mut open_regular_file(tmp)?)?;
    let pins = [key.key_id()];
    fn non_empty(v: &Option<String>) -> Option<&[u8]> {
        v.as_deref().map(str::as_bytes).filter(|b| !b.is_empty())
    }
    let opts = VerifyOptions {
        pins: &pins,
        profile: None,
        digest_pin: None,
        expected_name: &p.name,
        expected_repo: non_empty(&args.repo),
        expected_revision: non_empty(&args.revision),
        expected_tag: non_empty(&args.tag),
        expected_run: non_empty(&args.run),
    };
    input.rewind().map_err(|source| io_error(p.input, source))?;
    verify_artifact(&written, &mut BufReader::new(input), &opts)?;

    if args.force {
        fs::rename(tmp, &p.out).map_err(|source| io_error(&p.out, source))?;
    } else {
        match fs::hard_link(tmp, &p.out) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(ToolError::OutputExists(p.out.clone()))
            }
            // shortcut: any other link failure after creating a file in the
            // same directory is taken as "no hard links here"; add a
            // reservation-file path if users hit it on real release dirs.
            Err(_) => return Err(ToolError::NoHardLinks(p.out.clone())),
        }
    }
    sync_dir(&p.dir).map_err(|source| ToolError::PublicationUncertain {
        path: p.out.clone(),
        source,
    })?;
    Ok(())
}

fn io_error(path: &Path, source: io::Error) -> ToolError {
    ToolError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Quotes `s` for a POSIX shell: unchanged if it has only safe characters,
/// otherwise in single quotes with each `'` written as `'\''`.
pub fn shell_quote(s: &str) -> String {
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

#[cfg(test)]
mod backend_tests {
    use super::*;

    fn args(force: bool) -> SignArgs {
        SignArgs {
            files: Vec::new(),
            out_dir: None,
            hash: HashArg::Sha384,
            name: None,
            repo: None,
            revision: None,
            tag: None,
            run: None,
            force,
            key_file: None,
            profile: None,
        }
    }

    /// A `.pqsig` that appears after the existence check (step 2) and before
    /// the move is never replaced without `--force` (Requirement 8.5); the
    /// race is staged by calling step 3 on a plan whose output now exists.
    #[test]
    fn a_signature_created_after_the_check_is_left_untouched() {
        let dir = std::env::temp_dir().join(format!("pqvcs-sign-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let input = dir.join("app");
        fs::write(&input, b"app").unwrap();
        let out = dir.join("app.pqsig");
        let p = Plan {
            input: &input,
            name: b"app".to_vec(),
            dir: dir.clone(),
            out: out.clone(),
        };
        let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        fs::write(&out, b"someone else's file").unwrap();

        let err = sign_one(&p, &key, &args(false)).unwrap_err();
        assert!(
            matches!(err, ToolError::OutputExists(ref o) if o == &out),
            "{err:?}"
        );
        assert_eq!(fs::read(&out).unwrap(), b"someone else's file");
        let left: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert_eq!(left.len(), 2, "{left:?}");

        // With --force the move replaces it.
        sign_one(&p, &key, &args(true)).unwrap();
        assert_ne!(fs::read(&out).unwrap(), b"someone else's file");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Directory-open and directory-flush failures are injected only after a
    /// hard link or rename has succeeded. The output is therefore present,
    /// the result is uncertain rather than success or clean failure, and a
    /// no-force retry refuses to replace it. These are simulated operating
    /// system failures in disposable directories, not physical power-loss
    /// evidence.
    #[cfg(unix)]
    #[test]
    fn directory_sync_failure_after_publication_is_uncertain() {
        use pqvcs_keystore::file::{fail_next_dir_sync_for_test, DirSyncFault};

        let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        for force in [false, true] {
            for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
                let dir = std::env::temp_dir().join(format!(
                    "pqvcs-sign-publish-uncertain-{}-{force}-{:?}",
                    std::process::id(),
                    fault
                ));
                let _ = fs::remove_dir_all(&dir);
                fs::create_dir_all(&dir).unwrap();
                let input = dir.join("app");
                fs::write(&input, b"app").unwrap();
                let out = dir.join("app.pqsig");
                let p = Plan {
                    input: &input,
                    name: b"app".to_vec(),
                    dir: dir.clone(),
                    out: out.clone(),
                };
                fail_next_dir_sync_for_test(&dir, fault);

                let err = sign_one(&p, &key, &args(force)).unwrap_err();
                match err {
                    ToolError::PublicationUncertain { path, source } => {
                        assert_eq!(path, out);
                        assert!(
                            source.to_string().contains("injected directory"),
                            "{source}"
                        );
                    }
                    other => panic!("{other:?}"),
                }
                assert!(
                    out.is_file(),
                    "publication happened before the flush failed"
                );
                assert_eq!(
                    fs::read_dir(&dir).unwrap().count(),
                    2,
                    "no temporary file left"
                );

                let retry = sign_one(&p, &key, &args(false)).unwrap_err();
                assert!(
                    matches!(retry, ToolError::OutputExists(ref o) if o == &out),
                    "{retry:?}"
                );
                fs::remove_dir_all(&dir).unwrap();
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_hard_link_failure_is_no_hard_links() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-no-hard-links-{}", std::process::id()));
        let tmp_dir = Path::new("/dev/shm").join(format!(
            "pqvcs-sign-no-hard-links-tmp-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let input = dir.join("app");
        fs::write(&input, b"app").unwrap();
        let out = dir.join("app.pqsig");
        let p = Plan {
            input: &input,
            name: b"app".to_vec(),
            dir: dir.clone(),
            out: out.clone(),
        };
        let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let args = args(false);
        let mut input_file = open_regular_file(p.input).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file))
                .unwrap();
        let bytes = SignatureFile::sign(
            &key,
            digest,
            length,
            Claims::new(0).with_name(p.name.clone()),
        )
        .unwrap()
        .encode()
        .unwrap();

        // write_and_place accepts the temp file as a parameter. Putting it on
        // a different filesystem makes the link fail deterministically with
        // EXDEV while the output directory stays writable.
        let tmp = tmp_dir.join("signature-tmp");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .unwrap();
        let err =
            write_and_place(&p, &key, &args, &bytes, &tmp, file, &mut input_file).unwrap_err();
        assert!(
            matches!(err, ToolError::NoHardLinks(ref o) if o == &out),
            "{err:?}"
        );
        assert!(!out.exists());
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&tmp_dir).unwrap();
    }
}
