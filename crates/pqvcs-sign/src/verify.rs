//! `verify` (check a file against pinned Key_IDs) and `inspect` (show a
//! Signature_File without trusting it). Requirements 9 and 10. Task 5.4.
//!
//! Every check is the kernel's [`verify_artifact`]; this module only reads
//! the files, parses the flags and prints. Text from a Signature_File is
//! shown through [`escape`] (Requirement 10.3).

use std::ffi::OsString;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::artifact::{
    read_signature_file, verify_artifact, ArtifactDigest, Claims, SignatureFile, VerifiedArtifact,
    VerifyOptions,
};
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::ArtifactError;

use crate::display::{escape, utc_time};
use crate::error::ToolError;
use crate::json::{self, Json};
use crate::keys::{profile_name, ProfileArg};
use crate::output::{self, BatchOut, OutputMode};
use crate::regular_file::open_regular_file;
use crate::sign::{name_bytes, SIGNATURE_SUFFIX};

/// Maximum size of a `--key-file`, in bytes (64 KiB).
const MAX_KEY_FILE_LEN: usize = 64 * 1024;
/// Read cap for `--key-file`: one byte over [`MAX_KEY_FILE_LEN`].
const KEY_FILE_READ_CAP: u64 = 65_537;

/// Flags for `pqvcs-sign verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// The files to verify.
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,
    /// A Key_ID the project publishes (96 hex characters). Repeat for several.
    #[arg(
        long = "key",
        value_name = "KEY_ID",
        value_parser = parse_key_id,
        required_unless_present = "key_files"
    )]
    pub keys: Vec<KeyId>,
    /// Read pinned Key_IDs from this file (one 96-hex Key_ID per line; blank lines and `#` comments ignored). Repeat for several.
    #[arg(
        long = "key-file",
        value_name = "PATH",
        required_unless_present = "keys"
    )]
    pub key_files: Vec<PathBuf>,
    /// The signature file (default: FILE.pqsig; one input only).
    #[arg(long, value_name = "S", conflicts_with = "sig_dir")]
    pub sig: Option<PathBuf>,
    /// Look for .pqsig files in this directory instead of next to each file.
    #[arg(long, value_name = "D", conflicts_with = "sig")]
    pub sig_dir: Option<PathBuf>,
    /// Also require this digest, as sha384:<hex> or sha512:<hex> (one input only).
    #[arg(long, value_name = "D", value_parser = parse_digest)]
    pub digest: Option<ArtifactDigest>,
    /// The profile the signature must use.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// The signed name to expect, instead of FILE's file name (one input only).
    #[arg(long, value_name = "N")]
    pub name: Option<String>,
    /// The signed source repository to expect.
    #[arg(long, value_name = "R")]
    pub repo: Option<String>,
    /// The signed source revision to expect.
    #[arg(long, value_name = "V")]
    pub revision: Option<String>,
    /// The signed release tag to expect.
    #[arg(long, value_name = "T")]
    pub tag: Option<String>,
    /// The signed CI run to expect.
    #[arg(long, value_name = "U")]
    pub run: Option<String>,
}

/// Flags for `pqvcs-sign inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// The signature file to show.
    #[arg(value_name = "FILE.pqsig")]
    pub signature: PathBuf,
}

/// A Key_ID: exactly 96 hexadecimal characters, either case.
fn parse_key_id(s: &str) -> Result<KeyId, String> {
    let bad = || "expected a Key_ID: 96 hexadecimal characters".to_owned();
    if s.len() != KeyId::LEN.saturating_mul(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut id = [0u8; KeyId::LEN];
    hex::decode_to_slice(s, &mut id).map_err(|_| bad())?;
    Ok(KeyId(id))
}

/// Parses 96-character hex Key_IDs from key-file bytes, ignoring blank lines
/// and `#` comments. Rejects invalid UTF-8, malformed hex lines, and files
/// containing zero keys.
fn parse_key_file_bytes(path: &Path, bytes: &[u8]) -> Result<Vec<KeyId>, ToolError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ToolError::KeyFile {
        path: path.to_path_buf(),
        reason: "key file is not valid UTF-8".to_owned(),
    })?;
    let mut ids = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let content = raw_line.split('#').next().unwrap_or("").trim();
        if content.is_empty() {
            continue;
        }
        let line_no = idx.saturating_add(1);
        let id = parse_key_id(content).map_err(|reason| ToolError::KeyFile {
            path: path.to_path_buf(),
            reason: format!("line {line_no}: {reason}"),
        })?;
        ids.push(id);
    }
    if ids.is_empty() {
        return Err(ToolError::KeyFile {
            path: path.to_path_buf(),
            reason: "key file contains no Key_IDs".to_owned(),
        });
    }
    Ok(ids)
}

/// Loads pinned Key_IDs from a regular `--key-file`, capped at 64 KiB.
fn load_key_file(path: &Path) -> Result<Vec<KeyId>, ToolError> {
    let mut file = open_regular_file(path)?;
    let mut bytes = Vec::new();
    Read::take(&mut file, KEY_FILE_READ_CAP)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    if bytes.len() > MAX_KEY_FILE_LEN {
        return Err(ToolError::KeyFile {
            path: path.to_path_buf(),
            reason: "key file is larger than 64 KiB".to_owned(),
        });
    }
    parse_key_file_bytes(path, &bytes)
}

/// Merges inline `--key` pins and `--key-file` pins, validating all key files
/// before any artifact is read.
fn load_pins(args: &VerifyArgs) -> Result<Vec<KeyId>, ToolError> {
    let mut pins = args.keys.clone();
    for path in &args.key_files {
        for id in load_key_file(path)? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if pins.is_empty() {
        return Err(ToolError::Verify(ArtifactError::NoPins));
    }
    Ok(pins)
}

/// An Artifact_Digest in its rendered form (Requirement 5.3).
fn parse_digest(s: &str) -> Result<ArtifactDigest, String> {
    ArtifactDigest::parse(s)
        .map_err(|_| "expected sha384:<96 lowercase hex> or sha512:<128 lowercase hex>".to_owned())
}

fn io_error(path: &Path, source: std::io::Error) -> ToolError {
    ToolError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Reads a Signature_File, at most 64 KiB and one byte (Requirement 7.4).
fn read_sig(path: &Path) -> Result<Vec<u8>, ToolError> {
    let mut file = open_regular_file(path)?;
    read_signature_file(&mut file).map_err(|e| match e {
        ArtifactError::Io(source) => io_error(path, source),
        other => other.into(),
    })
}

/// Computes the `.pqsig` path for `input` according to `--sig` and `--sig-dir`.
fn resolve_sig_path(input: &Path, args: &VerifyArgs) -> Result<PathBuf, ToolError> {
    if let Some(sig) = &args.sig {
        return Ok(sig.clone());
    }
    if let Some(dir) = &args.sig_dir {
        let file_name = input
            .file_name()
            .ok_or_else(|| ToolError::NotRegularFile(input.to_path_buf()))?;
        let mut sig_name = OsString::from(file_name);
        sig_name.push(SIGNATURE_SUFFIX);
        return Ok(dir.join(sig_name));
    }
    let mut p = input.as_os_str().to_os_string();
    p.push(SIGNATURE_SUFFIX);
    Ok(PathBuf::from(p))
}

/// Verifies a single file against `pins` and `args`.
fn verify_one(
    input: &Path,
    pins: &[KeyId],
    args: &VerifyArgs,
) -> Result<(PathBuf, VerifiedArtifact), ToolError> {
    let sig_path = resolve_sig_path(input, args)?;
    let sig = read_sig(&sig_path)?;
    let file = open_regular_file(input)?;
    let expected_name = match &args.name {
        Some(n) => n.as_bytes().to_vec(),
        None => input.file_name().map(name_bytes).unwrap_or_default(),
    };
    let opts = VerifyOptions {
        pins,
        profile: args.profile.map(Profile::from),
        digest_pin: args.digest.as_ref(),
        expected_name: &expected_name,
        expected_repo: args.repo.as_deref().map(str::as_bytes),
        expected_revision: args.revision.as_deref().map(str::as_bytes),
        expected_tag: args.tag.as_deref().map(str::as_bytes),
        expected_run: args.run.as_deref().map(str::as_bytes),
    };
    let v = verify_artifact(&sig, &mut BufReader::new(file), &opts).map_err(|e| match e {
        ArtifactError::Io(source) => io_error(input, source),
        other => other.into(),
    })?;
    Ok((sig_path, v))
}

/// Builds the JSON object for a single verified file.
fn verified_json(input: &Path, sig_path: &Path, v: &VerifiedArtifact) -> Json {
    Json::Object(vec![
        ("verified", Json::Bool(true)),
        ("file", Json::text(input.display().to_string())),
        ("signature", Json::text(sig_path.display().to_string())),
        ("digest", Json::text(v.digest.render())),
        ("key_id", Json::text(hex::encode(v.key_id.as_bytes()))),
        ("profile", Json::text(profile_name(v.profile))),
        ("algorithm", Json::text(escape(v.alg.id()))),
        ("statement_id", Json::text(v.statement_id.to_string())),
        ("claims", claims_json(&v.claims)),
    ])
}

/// Writes the human-readable verification block for one file into `out`.
fn write_verified_human(out: &mut BatchOut, input: &Path, v: &VerifiedArtifact) {
    out.line(format_args!("verified {}", input.display()));
    out.line(format_args!("  digest     {}", v.digest));
    out.line(format_args!(
        "  key        {}",
        hex::encode(v.key_id.as_bytes())
    ));
    out.line(format_args!(
        "  profile    {} ({})",
        profile_name(v.profile),
        escape(v.alg.id())
    ));
    out.line(format_args!("  statement  {}", v.statement_id));
    out.line(format_args!(
        "claims made by the signer (not checked by anyone):"
    ));
    write_claims_batch(out, &v.claims);
}

/// `pqvcs-sign verify`: verifies one or more files (Requirement 9). `main`
/// prints a failure as `NOT VERIFIED: <reason>`.
pub fn verify(args: &VerifyArgs) -> Result<(), ToolError> {
    verify_with_mode(args, OutputMode::Human)
}

/// Like [`verify`], formatting output according to `mode`.
pub fn verify_with_mode(args: &VerifyArgs, mode: OutputMode) -> Result<(), ToolError> {
    if args.files.len() != 1 {
        if args.sig.is_some() {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "--sig can be used only with one file\n",
            )
            .exit();
        }
        if args.digest.is_some() {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "--digest can be used only with one file\n",
            )
            .exit();
        }
        if args.name.is_some() {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "--name can be used only with one file\n",
            )
            .exit();
        }
    }

    let pins = load_pins(args)?;

    if let [single] = args.files.as_slice() {
        let (sig_path, v) = verify_one(single, &pins, args)?;
        return match mode {
            OutputMode::Human => {
                let mut out = BatchOut::default();
                write_verified_human(&mut out, single, &v);
                out.line(format_args!(
                    "Pin the digest and the key, not the .pqsig file."
                ));
                out.finish()
            }
            OutputMode::Quiet => Ok(()),
            OutputMode::Json => output::write_raw_out(&json::success(
                "verify",
                verified_json(single, &sig_path, &v),
            )),
        };
    }

    let mut out = BatchOut::default();
    let mut verified_paths: Vec<PathBuf> = Vec::new();
    let mut failed: Vec<(PathBuf, ToolError)> = Vec::new();
    let mut json_files: Vec<Json> = Vec::new();

    for input in &args.files {
        match verify_one(input, &pins, args) {
            Ok((sig_path, v)) => {
                verified_paths.push(input.clone());
                match mode {
                    OutputMode::Human => write_verified_human(&mut out, input, &v),
                    OutputMode::Json => json_files.push(verified_json(input, &sig_path, &v)),
                    OutputMode::Quiet => {}
                }
            }
            Err(e) => {
                if !mode.is_json() {
                    errln!("NOT VERIFIED {}: {e}", input.display());
                }
                failed.push((input.clone(), e));
            }
        }
    }

    if !failed.is_empty() {
        return Err(ToolError::BatchVerify {
            verified: verified_paths,
            failed,
        });
    }

    match mode {
        OutputMode::Human => {
            out.line(format_args!(
                "Pin the digest and the key, not the .pqsig file."
            ));
            out.finish()
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let data = Json::Object(vec![
                ("verified", Json::Bool(true)),
                ("files", Json::Array(json_files)),
            ]);
            output::write_raw_out(&json::success("verify", data))
        }
    }
}

/// `pqvcs-sign inspect`: shows a Signature_File without trusting it
/// (Requirement 10).
pub fn inspect(args: &InspectArgs) -> Result<(), ToolError> {
    inspect_with_mode(args, OutputMode::Human)
}

/// Like [`inspect`], formatting output according to `mode`.
pub fn inspect_with_mode(args: &InspectArgs, mode: OutputMode) -> Result<(), ToolError> {
    let bytes = read_sig(&args.signature)?;
    let malformed = |e| ToolError::Verify(ArtifactError::Malformed(e));
    let file = SignatureFile::decode(&bytes).map_err(malformed)?;
    let statement = file.statement().map_err(malformed)?;
    let s = &statement.record;
    let statement_id = file.statement_id()?;

    match mode {
        OutputMode::Human => {
            outln!("not verified: this only shows what the file says");
            outln!("  file       {}", args.signature.display());
            outln!(
                "  profile    {} ({})",
                profile_name(statement.header.profile),
                escape(statement.header.alg.id())
            );
            outln!("  key        {}", hex::encode(s.signer.key_id().as_bytes()));
            outln!("  digest     {}", s.digest);
            outln!("  length     {}", s.length);
            outln!("  statement  {statement_id}");
            outln!("claims made by the signer (not checked by anyone):");
            print_claims(&s.claims)?;
            outln!(
                "To trust this file, check it with `pqvcs-sign verify <file> --key <Key_ID>`, using a \
                 Key_ID the project publishes, not the one above."
            );
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let data = Json::Object(vec![
                ("verified", Json::Bool(false)),
                ("file", Json::text(args.signature.display().to_string())),
                (
                    "profile",
                    Json::text(profile_name(statement.header.profile)),
                ),
                ("algorithm", Json::text(escape(statement.header.alg.id()))),
                (
                    "key_id",
                    Json::text(hex::encode(s.signer.key_id().as_bytes())),
                ),
                ("digest", Json::text(s.digest.render())),
                ("length", Json::Number(s.length)),
                ("statement_id", Json::text(statement_id.to_string())),
                ("claims", claims_json(&s.claims)),
            ]);
            output::write_raw_out(&json::success("inspect", data))
        }
    }
}

/// Encodes untrusted Claims for JSON output, escaping bytes before JSON string
/// encoding so control characters and invalid UTF-8 remain deterministic
/// printable text.
fn claims_json(c: &Claims) -> Json {
    let opt = |v: &Option<Vec<u8>>| Json::opt_text(v.as_deref().map(escape));
    Json::Object(vec![
        ("name", opt(&c.name)),
        ("repository", opt(&c.source_repository)),
        ("revision", opt(&c.source_revision)),
        ("tag", opt(&c.release_tag)),
        ("run", opt(&c.ci_run)),
        ("signed_at_utc", Json::text(utc_time(c.signing_time))),
        ("signed_at_ms", Json::Number(c.signing_time)),
    ])
}

/// Prints the Claims, escaped; an absent claim shows as `(none)`.
fn print_claims(c: &Claims) -> Result<(), ToolError> {
    let show = |v: &Option<Vec<u8>>| match v {
        Some(b) => format!("\"{}\"", escape(b)),
        None => "(none)".to_owned(),
    };
    outln!("  name       {}", show(&c.name));
    outln!("  repository {}", show(&c.source_repository));
    outln!("  revision   {}", show(&c.source_revision));
    outln!("  tag        {}", show(&c.release_tag));
    outln!("  run        {}", show(&c.ci_run));
    outln!("  signed at  {} (UTC)", utc_time(c.signing_time));
    Ok(())
}

/// Writes the Claims into `BatchOut`, escaped; an absent claim shows as `(none)`.
fn write_claims_batch(out: &mut BatchOut, c: &Claims) {
    let show = |v: &Option<Vec<u8>>| match v {
        Some(b) => format!("\"{}\"", escape(b)),
        None => "(none)".to_owned(),
    };
    out.line(format_args!("  name       {}", show(&c.name)));
    out.line(format_args!("  repository {}", show(&c.source_repository)));
    out.line(format_args!("  revision   {}", show(&c.source_revision)));
    out.line(format_args!("  tag        {}", show(&c.release_tag)));
    out.line(format_args!("  run        {}", show(&c.ci_run)));
    out.line(format_args!(
        "  signed at  {} (UTC)",
        utc_time(c.signing_time)
    ));
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn key_file_parses_hex_comments_and_blank_lines() {
        let k1 = "01".repeat(48);
        let k2 = "AB".repeat(48);
        let content = format!(
            "# Release signing keys\n\n  {k1}  \r\n# inline comment below\n{k2} # 2026 key\n   \n"
        );
        let ids = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap();
        assert_eq!(ids, vec![KeyId([0x01; 48]), KeyId([0xab; 48])]);
    }

    #[test]
    fn key_file_rejects_empty_and_comment_only_files() {
        for content in ["", "   \n\t\r\n", "# only a comment\n# and another\n"] {
            let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
            assert_eq!(err.stable_kind(), "key_file_error");
            assert!(err.to_string().contains("no Key_IDs"), "{err}");
        }
    }

    #[test]
    fn key_file_rejects_malformed_hex_with_line_number() {
        let valid = "aa".repeat(48);
        let content = format!("# header\n{valid}\nnot-a-valid-key\n");
        let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        let msg = err.to_string();
        assert!(msg.contains("line 3"), "{msg}");
        assert!(msg.contains("96 hexadecimal characters"), "{msg}");
    }

    #[test]
    fn key_file_rejects_invalid_utf8() {
        let err = parse_key_file_bytes(Path::new("keys.txt"), &[0xff, 0xfe]).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[test]
    fn key_file_rejects_oversized_file() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-key-file-big-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.txt");
        fs::write(&path, vec![b'#'; MAX_KEY_FILE_LEN + 1]).unwrap();
        let err = load_key_file(&path).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        assert!(err.to_string().contains("64 KiB"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
