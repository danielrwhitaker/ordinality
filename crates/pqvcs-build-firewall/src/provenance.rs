//! Locked dependency-graph provenance (M4 Wave 1 Task 1.68).
//!
//! Qualification proves that the locked dependency candidate is the approved
//! graph. Provenance then binds that logical graph to physical crates.io
//! archives available offline: every registry archive in the selected closure
//! must hash to both the `Cargo.lock` checksum and the approved-graph checksum.
//! A missing, unreadable, symlinked or substituted archive refuses the whole
//! attestation; no partial attestation exists.
//!
//! [`GraphAttestation::to_cyclonedx_json`] emits a deterministic CycloneDX 1.5
//! SBOM and [`GraphAttestation::to_vet_audit_toml`] emits deterministic
//! cargo-vet-style provenance evidence. Neither output is a reproducible-build
//! claim: reproducibility remains outside Task 1.68's scope.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;

use crate::lockfile::parse_cargo_lock;
use crate::policy::{is_sha256_hex, parse_approved_policy, PackageKind};
use crate::regular_file;
use crate::LockedGraphPermit;

/// One registry package in the qualified locked closure.
///
/// The pure attestation core receives this already-parsed evidence. `lock_sha256`
/// and `approved_sha256` are checked independently before an archive is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosurePackage {
    /// Package name.
    pub name: String,
    /// Exact package version.
    pub version: String,
    /// SHA-256 checksum recorded in `Cargo.lock`.
    pub lock_sha256: String,
    /// SHA-256 checksum recorded in `approved-graph.toml`.
    pub approved_sha256: String,
    /// SPDX license expression approved for this exact package.
    pub license: String,
    /// Registry source string approved for this exact package.
    pub source: String,
}

/// Archive bytes or a rejected archive-like directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceArchive {
    /// Complete bytes of the `<name>-<version>.crate` archive.
    Bytes(Vec<u8>),
    /// The archive path is a symlink. Symlinks are never followed.
    Symlink,
}

/// Read-only source of offline crate archives used by [`attest_closure`].
///
/// Implementations must use the cargo registry-cache filename layout
/// `<name>-<version>.crate`. Returning `Ok(None)` means the archive is absent.
pub trait SourceReader {
    /// Reads one archive without following symlinks.
    fn read_archive(&self, name: &str, version: &str) -> Result<Option<SourceArchive>, io::Error>;

    /// Counts archive entries that are not part of the qualified closure.
    ///
    /// `closure_archives` contains the exact filenames that belong to the
    /// closure. Implementations may count non-closure entries without opening
    /// them; they remain evidence only and never fail attestation.
    fn count_unused_archives(
        &self,
        closure_archives: &BTreeSet<String>,
    ) -> Result<usize, io::Error>;
}

/// One package whose archive hash matched both supply-chain inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedPackage {
    /// Package name.
    pub name: String,
    /// Exact package version.
    pub version: String,
    /// Verified lowercase hexadecimal SHA-256 of the crate archive.
    pub sha256: String,
    /// SPDX license expression from the approved graph.
    pub license: String,
    /// Registry source string from the approved graph and lockfile.
    pub source: String,
}

/// A complete offline provenance attestation for the locked graph.
///
/// Values can only be constructed by successfully verifying every registry
/// archive in the closure. `#[non_exhaustive]` and private fields prevent
/// callers from fabricating or mutating an attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GraphAttestation {
    packages: Vec<AttestedPackage>,
    closure_digest: Vec<u8>,
    closure_digest_hex: String,
    unused_archives: usize,
}

impl GraphAttestation {
    fn new(
        packages: Vec<AttestedPackage>,
        closure_digest: Vec<u8>,
        unused_archives: usize,
    ) -> Self {
        let closure_digest_hex = hex_encode(&closure_digest);
        Self {
            packages,
            closure_digest,
            closure_digest_hex,
            unused_archives,
        }
    }

    /// Sorted packages bound into this attestation.
    pub fn packages(&self) -> &[AttestedPackage] {
        &self.packages
    }

    /// Binary SHA-256 digest of the canonical closure encoding.
    pub fn closure_digest(&self) -> &[u8] {
        &self.closure_digest
    }

    /// Lowercase hexadecimal form of [`Self::closure_digest`].
    pub fn closure_digest_hex(&self) -> &str {
        &self.closure_digest_hex
    }

    /// Number of `.crate` archives present but not part of the closure.
    pub fn unused_archives(&self) -> usize {
        self.unused_archives
    }

    /// Renders a deterministic CycloneDX 1.5 JSON SBOM.
    ///
    /// There is deliberately no timestamp. The serial number is a deterministic
    /// UUID-shaped encoding of the first 16 digest bytes with RFC 4122 version
    /// and variant bits set; the full digest is also stored in metadata.
    pub fn to_cyclonedx_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"bomFormat\": \"CycloneDX\",\n");
        out.push_str("  \"specVersion\": \"1.5\",\n");
        out.push_str(&format!(
            "  \"serialNumber\": {},\n",
            json_string(&self.serial_number())
        ));
        out.push_str("  \"version\": 1,\n");
        out.push_str("  \"metadata\": {\n");
        out.push_str("    \"properties\": [\n");
        out.push_str(&format!(
            "      {{\"name\": \"pqvcs:closure-sha256\", \"value\": {}}},\n",
            json_string(self.closure_digest_hex())
        ));
        out.push_str(&format!(
            "      {{\"name\": \"pqvcs:unused-source-archives\", \"value\": {}}}\n",
            json_string(&self.unused_archives.to_string())
        ));
        out.push_str("    ]\n");
        out.push_str("  },\n");
        out.push_str("  \"components\": [");
        if self.packages.is_empty() {
            out.push_str("]\n");
        } else {
            out.push('\n');
        }
        let mut first = true;
        for package in &self.packages {
            if first {
                first = false;
            } else {
                out.push_str(",\n");
            }
            let purl = format!("pkg:cargo/{}@{}", package.name, package.version);
            out.push_str("    {\n");
            out.push_str("      \"type\": \"library\",\n");
            out.push_str(&format!("      \"bom-ref\": {},\n", json_string(&purl)));
            out.push_str(&format!(
                "      \"name\": {},\n",
                json_string(&package.name)
            ));
            out.push_str(&format!(
                "      \"version\": {},\n",
                json_string(&package.version)
            ));
            out.push_str(&format!("      \"purl\": {},\n", json_string(&purl)));
            out.push_str("      \"hashes\": [{\"alg\": \"SHA-256\", \"content\": ");
            out.push_str(&json_string(&package.sha256));
            out.push_str("}],\n");
            out.push_str("      \"licenses\": [{\"expression\": ");
            out.push_str(&json_string(&package.license));
            out.push_str("}],\n");
            out.push_str("      \"properties\": [{\"name\": \"pqvcs:source\", \"value\": ");
            out.push_str(&json_string(&package.source));
            out.push_str("}]\n");
            out.push_str("    }");
        }
        if !self.packages.is_empty() {
            out.push('\n');
        }
        out.push_str("  ]\n");
        out.push_str("}\n");
        out
    }

    /// Renders deterministic cargo-vet-style provenance evidence.
    ///
    /// The custom `source-verified` criterion deliberately does not imply
    /// `safe-to-run` or `safe-to-deploy`: this output records archive-hash
    /// provenance only and is not a code-safety audit.
    pub fn to_vet_audit_toml(&self) -> String {
        let mut out = String::from(
            "# Deterministic locked-graph provenance evidence from pqvcs-build-firewall.\n\
             # This is offline source-hash evidence, not a code-safety audit.\n\n\
             [criteria.source-verified]\n\
             description = \"Source archive SHA-256 verified offline against the approved dependency graph; not a safety review.\"\n",
        );
        for package in &self.packages {
            out.push_str(&format!(
                "\n[[audits.{}]]\nversion = {}\ncriteria = \"source-verified\"\nnotes = {}\n",
                toml_string(&package.name),
                toml_string(&package.version),
                toml_string(&format!(
                    "source hash verified offline against approved graph: sha256={}",
                    package.sha256
                )),
            ));
        }
        out
    }

    fn serial_number(&self) -> String {
        let mut bytes = [0_u8; 16];
        for (index, byte) in self.closure_digest.iter().take(16).enumerate() {
            if let Some(slot) = bytes.get_mut(index) {
                *slot = *byte;
            }
        }
        if let Some(byte) = bytes.get_mut(6) {
            *byte = (*byte & 0x0f) | 0x40;
        }
        if let Some(byte) = bytes.get_mut(8) {
            *byte = (*byte & 0x3f) | 0x80;
        }
        let mut out = String::from("urn:uuid:");
        for (index, byte) in bytes.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            push_hex_byte(&mut out, *byte);
        }
        out
    }
}

/// A typed refusal of offline locked-graph provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceRefusal {
    /// A checked-in provenance input could not be read or parsed.
    Input {
        /// Input role.
        input: &'static str,
        /// Read or parse detail.
        detail: String,
    },
    /// Lockfile and approved-graph package sets or scalar facts disagree.
    InconsistentClosure {
        /// Inconsistency detail.
        detail: String,
    },
    /// The pure closure input contains the same name/version twice.
    DuplicatePackage {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// A required crate archive is absent.
    MissingSource {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// Expected archive SHA-256 hex.
        expected: String,
    },
    /// A required crate archive exists but cannot be read.
    UnreadableSource {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// Expected archive SHA-256 hex.
        expected: String,
        /// I/O error detail.
        error: String,
    },
    /// A required crate archive path is a symlink.
    SymlinkSource {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// Expected archive SHA-256 hex.
        expected: String,
    },
    /// Archive bytes do not match the approved checksum.
    SourceChecksumMismatch {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// SHA-256 required by both supply-chain inputs.
        expected: String,
        /// SHA-256 computed from the archive bytes.
        actual: String,
    },
    /// `Cargo.lock` and the approved graph record different checksums.
    LockApprovedChecksumMismatch {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// Approved graph SHA-256.
        expected: String,
        /// Cargo.lock SHA-256.
        actual: String,
    },
    /// The source directory inventory needed for unused-archive evidence failed.
    SourceInventory {
        /// I/O error detail.
        error: String,
    },
}

impl fmt::Display for ProvenanceRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input { input, detail } => {
                write!(f, "provenance input {input} could not be read or parsed: {detail}")
            }
            Self::InconsistentClosure { detail } => {
                write!(f, "locked closure is inconsistent: {detail}")
            }
            Self::DuplicatePackage { name, version } => {
                write!(f, "duplicate package {name} {version} in provenance closure")
            }
            Self::MissingSource {
                name,
                version,
                expected,
            } => write!(
                f,
                "registry package {name} {version} source archive is missing (expected sha256 {expected})"
            ),
            Self::UnreadableSource {
                name,
                version,
                expected,
                error,
            } => write!(
                f,
                "registry package {name} {version} source archive is unreadable (expected sha256 {expected}): {error}"
            ),
            Self::SymlinkSource {
                name,
                version,
                expected,
            } => write!(
                f,
                "registry package {name} {version} source archive is a symlink (expected sha256 {expected})"
            ),
            Self::SourceChecksumMismatch {
                name,
                version,
                expected,
                actual,
            } => write!(
                f,
                "registry package {name} {version} source sha256 mismatch: expected {expected}, actual {actual}"
            ),
            Self::LockApprovedChecksumMismatch {
                name,
                version,
                expected,
                actual,
            } => write!(
                f,
                "registry package {name} {version} Cargo.lock sha256 {actual} differs from approved graph sha256 {expected}"
            ),
            Self::SourceInventory { error } => {
                write!(f, "source archive inventory failed: {error}")
            }
        }
    }
}

impl std::error::Error for ProvenanceRefusal {}

impl ProvenanceRefusal {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Input { .. } => "ERR_PROVENANCE_INPUT",
            Self::InconsistentClosure { .. } => "ERR_CLOSURE_INCONSISTENT",
            Self::DuplicatePackage { .. } => "ERR_DUPLICATE_PACKAGE",
            Self::MissingSource { .. } => "ERR_SOURCE_MISSING",
            Self::UnreadableSource { .. } => "ERR_SOURCE_UNREADABLE",
            Self::SymlinkSource { .. } => "ERR_SOURCE_SYMLINK",
            Self::SourceChecksumMismatch { .. } => "ERR_SOURCE_CHECKSUM_MISMATCH",
            Self::LockApprovedChecksumMismatch { .. } => "ERR_LOCK_APPROVED_CHECKSUM_MISMATCH",
            Self::SourceInventory { .. } => "ERR_SOURCE_INVENTORY",
        }
    }
}

/// Verifies parsed closure packages against offline archives.
///
/// The input order does not matter: packages are sorted by `(name, version)`
/// before verification and canonical hashing. The first failure in that sorted
/// order is returned, and no attestation value is produced for any failure.
pub fn attest_closure(
    packages: &[ClosurePackage],
    archives: &dyn SourceReader,
) -> Result<GraphAttestation, ProvenanceRefusal> {
    let mut sorted = packages.to_vec();
    sorted.sort_by(|left, right| (&left.name, &left.version).cmp(&(&right.name, &right.version)));

    let mut seen = BTreeSet::new();
    for package in &sorted {
        let key = (package.name.clone(), package.version.clone());
        if !seen.insert(key) {
            return Err(ProvenanceRefusal::DuplicatePackage {
                name: package.name.clone(),
                version: package.version.clone(),
            });
        }
    }

    let mut attested = Vec::with_capacity(sorted.len());
    let mut closure_archives = BTreeSet::new();
    for package in &sorted {
        closure_archives.insert(archive_file_name(&package.name, &package.version));
        if !is_sha256_hex(&package.lock_sha256) || !is_sha256_hex(&package.approved_sha256) {
            return Err(ProvenanceRefusal::InconsistentClosure {
                detail: format!(
                    "registry package {} {} does not have lowercase sha256 checksums in both inputs",
                    package.name, package.version
                ),
            });
        }
        if package.lock_sha256 != package.approved_sha256 {
            return Err(ProvenanceRefusal::LockApprovedChecksumMismatch {
                name: package.name.clone(),
                version: package.version.clone(),
                expected: package.approved_sha256.clone(),
                actual: package.lock_sha256.clone(),
            });
        }

        let expected = package.approved_sha256.clone();
        let archive = archives
            .read_archive(&package.name, &package.version)
            .map_err(|error| ProvenanceRefusal::UnreadableSource {
                name: package.name.clone(),
                version: package.version.clone(),
                expected: expected.clone(),
                error: error.to_string(),
            })?;
        let Some(archive) = archive else {
            return Err(ProvenanceRefusal::MissingSource {
                name: package.name.clone(),
                version: package.version.clone(),
                expected,
            });
        };
        let bytes = match archive {
            SourceArchive::Bytes(bytes) => bytes,
            SourceArchive::Symlink => {
                return Err(ProvenanceRefusal::SymlinkSource {
                    name: package.name.clone(),
                    version: package.version.clone(),
                    expected,
                });
            }
        };
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(ProvenanceRefusal::SourceChecksumMismatch {
                name: package.name.clone(),
                version: package.version.clone(),
                expected,
                actual,
            });
        }
        attested.push(AttestedPackage {
            name: package.name.clone(),
            version: package.version.clone(),
            sha256: expected,
            license: package.license.clone(),
            source: package.source.clone(),
        });
    }

    let unused_archives = archives
        .count_unused_archives(&closure_archives)
        .map_err(|error| ProvenanceRefusal::SourceInventory {
            error: error.to_string(),
        })?;
    let closure_digest = canonical_closure_digest(&attested);
    Ok(GraphAttestation::new(
        attested,
        closure_digest,
        unused_archives,
    ))
}

/// Verifies the workspace's locked graph against an offline archive directory.
///
/// `permit` is required proof that [`crate::qualify_locked_graph`] ran first.
/// Qualification has already established that the metadata resolve graph and
/// `Cargo.lock` are the same package set, so this deliberately performs no
/// second cargo-metadata process and no network access: the lockfile is the
/// offline closure witness, while the approved graph supplies exact approved
/// checksums, licenses and package kinds.
pub fn attest_locked_graph(
    root: &Path,
    sources: &Path,
    _permit: &LockedGraphPermit,
) -> Result<GraphAttestation, ProvenanceRefusal> {
    let cargo_lock = read_input(&root.join("Cargo.lock"), "Cargo.lock")?;
    let approved_graph = read_input(
        &root.join("supply-chain").join("approved-graph.toml"),
        "approved-graph.toml",
    )?;
    let packages = closure_packages(&cargo_lock, &approved_graph)?;
    attest_closure(&packages, &DirectorySourceReader::new(sources))
}

fn read_input(path: &Path, input: &'static str) -> Result<String, ProvenanceRefusal> {
    regular_file::read_to_string_bounded(path, regular_file::MAX_MANIFEST_BYTES).map_err(|error| {
        ProvenanceRefusal::Input {
            input,
            detail: format!("{}: {error}", path.display()),
        }
    })
}

fn input_error(input: &'static str, error: impl std::fmt::Display) -> ProvenanceRefusal {
    ProvenanceRefusal::Input {
        input,
        detail: error.to_string(),
    }
}

fn inconsistent(detail: impl Into<String>) -> ProvenanceRefusal {
    ProvenanceRefusal::InconsistentClosure {
        detail: detail.into(),
    }
}

fn closure_packages(
    cargo_lock_toml: &str,
    approved_policy_toml: &str,
) -> Result<Vec<ClosurePackage>, ProvenanceRefusal> {
    let lock =
        parse_cargo_lock(cargo_lock_toml).map_err(|error| input_error("Cargo.lock", error))?;
    let policy = parse_approved_policy(approved_policy_toml)
        .map_err(|error| input_error("approved-graph.toml", error))?;

    let mut packages = Vec::new();
    for ((name, version), locked) in &lock.packages {
        let key = (name.clone(), version.clone());
        let Some(approved) = policy.packages.get(&key) else {
            return Err(inconsistent(format!(
                "locked package {name} {version} is absent from the approved graph"
            )));
        };
        match approved.kind {
            PackageKind::Workspace => {
                if locked.source.is_some() || locked.checksum.is_some() {
                    return Err(inconsistent(format!(
                        "workspace package {name} {version} unexpectedly has a registry source or checksum"
                    )));
                }
            }
            PackageKind::Registry => {
                let Some(source) = locked.source.as_deref() else {
                    return Err(inconsistent(format!(
                        "registry package {name} {version} has no lockfile source"
                    )));
                };
                if source != policy.registry {
                    return Err(inconsistent(format!(
                        "registry package {name} {version} uses source {source}, not the approved registry"
                    )));
                }
                let Some(lock_sha256) = locked.checksum.clone() else {
                    return Err(inconsistent(format!(
                        "registry package {name} {version} has no Cargo.lock checksum"
                    )));
                };
                let Some(approved_sha256) = approved.checksum.clone() else {
                    return Err(inconsistent(format!(
                        "registry package {name} {version} has no approved checksum"
                    )));
                };
                packages.push(ClosurePackage {
                    name: approved.name.clone(),
                    version: approved.version.clone(),
                    lock_sha256,
                    approved_sha256,
                    license: approved.license.clone(),
                    source: source.to_owned(),
                });
            }
        }
    }
    for key in policy.packages.keys() {
        if !lock.packages.contains_key(key) {
            return Err(inconsistent(format!(
                "approved package {} {} is absent from Cargo.lock",
                key.0, key.1
            )));
        }
    }
    Ok(packages)
}

#[derive(Debug)]
struct DirectorySourceReader {
    root: PathBuf,
}

impl DirectorySourceReader {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    fn path(&self, name: &str, version: &str) -> PathBuf {
        self.root.join(archive_file_name(name, version))
    }
}

impl SourceReader for DirectorySourceReader {
    fn read_archive(&self, name: &str, version: &str) -> Result<Option<SourceArchive>, io::Error> {
        if !valid_file_component(name) || !valid_file_component(version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "package name or version is not a single filename component",
            ));
        }
        let path = self.path(name, version);
        let file = match regular_file::open_no_follow(&path) {
            Ok(regular_file::OpenOutcome::File(file)) => file,
            Ok(regular_file::OpenOutcome::Symlink) => return Ok(Some(SourceArchive::Symlink)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        regular_file::read_file_bounded(file, regular_file::MAX_ARCHIVE_BYTES)
            .map(|bytes| Some(SourceArchive::Bytes(bytes)))
    }

    fn count_unused_archives(
        &self,
        closure_archives: &BTreeSet<String>,
    ) -> Result<usize, io::Error> {
        let mut unused = 0_usize;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let filename = entry.file_name().to_string_lossy().into_owned();
            if (file_type.is_file() || file_type.is_symlink())
                && filename.ends_with(".crate")
                && !closure_archives.contains(&filename)
            {
                unused = unused.saturating_add(1);
            }
        }
        Ok(unused)
    }
}

fn valid_file_component(text: &str) -> bool {
    !text.is_empty() && text != "." && text != ".." && !text.contains(['/', '\\'])
}

fn archive_file_name(name: &str, version: &str) -> String {
    format!("{name}-{version}.crate")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn canonical_closure_digest(packages: &[AttestedPackage]) -> Vec<u8> {
    let mut canonical = Vec::new();
    push_len_prefixed_u64(&mut canonical, packages.len() as u64);
    for package in packages {
        push_len_prefixed(&mut canonical, &package.name);
        push_len_prefixed(&mut canonical, &package.version);
        push_len_prefixed(&mut canonical, &package.sha256);
        push_len_prefixed(&mut canonical, &package.license);
        push_len_prefixed(&mut canonical, &package.source);
    }
    digest::digest(&digest::SHA256, &canonical)
        .as_ref()
        .to_vec()
}

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) {
    push_len_prefixed_u64(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn push_len_prefixed_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn hex_char(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0'.saturating_add(nibble)),
        10..=15 => char::from(b'a'.saturating_add(nibble.saturating_sub(10))),
        _ => '\u{fffd}',
    }
}

fn push_hex_byte(out: &mut String, byte: u8) {
    out.push(hex_char(byte >> 4));
    out.push(hex_char(byte & 0x0f));
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        push_hex_byte(&mut out, *byte);
    }
    out
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            ch if ch <= '\u{001f}' => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch <= '\u{001f}' && ch != '\t') || ch == '\u{007f}' => {
                out.push_str(&format!("\\u{:04X}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MemoryReader {
        archives: BTreeMap<(String, String), Vec<u8>>,
    }

    impl SourceReader for MemoryReader {
        fn read_archive(
            &self,
            name: &str,
            version: &str,
        ) -> Result<Option<SourceArchive>, io::Error> {
            Ok(self
                .archives
                .get(&(name.to_owned(), version.to_owned()))
                .cloned()
                .map(SourceArchive::Bytes))
        }

        fn count_unused_archives(
            &self,
            _closure_archives: &BTreeSet<String>,
        ) -> Result<usize, io::Error> {
            Ok(0)
        }
    }

    fn package(name: &str, bytes: &[u8]) -> ClosurePackage {
        let sha = sha256_hex(bytes);
        ClosurePackage {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            lock_sha256: sha.clone(),
            approved_sha256: sha,
            license: "MIT OR \"Apache-2.0\"".to_owned(),
            source: "registry+https://github.com/rust-lang/crates.io-index".to_owned(),
        }
    }

    #[test]
    fn closure_digest_is_order_independent_and_json_is_structural() {
        let alpha = package("alpha", b"alpha");
        let beta = package("beta", b"beta");
        let mut archives = BTreeMap::new();
        archives.insert(("alpha".to_owned(), "1.0.0".to_owned()), b"alpha".to_vec());
        archives.insert(("beta".to_owned(), "1.0.0".to_owned()), b"beta".to_vec());
        let reader = MemoryReader { archives };
        let forward = attest_closure(&[alpha.clone(), beta.clone()], &reader).unwrap();
        let reverse = attest_closure(&[beta, alpha], &reader).unwrap();
        assert_eq!(forward.closure_digest(), reverse.closure_digest());
        assert_eq!(forward.to_cyclonedx_json(), reverse.to_cyclonedx_json());
        crate::json::parse(&forward.to_cyclonedx_json()).unwrap();
        assert!(forward.serial_number().starts_with("urn:uuid:"));
        assert_eq!(forward.serial_number().len(), "urn:uuid:".len() + 36);
    }

    #[test]
    fn vet_output_is_deterministic_and_uses_source_verified_criteria() {
        let alpha = package("alpha", b"alpha");
        let mut archives = BTreeMap::new();
        archives.insert(("alpha".to_owned(), "1.0.0".to_owned()), b"alpha".to_vec());
        let attestation = attest_closure(&[alpha], &MemoryReader { archives }).unwrap();
        let vet = attestation.to_vet_audit_toml();
        assert_eq!(vet, attestation.to_vet_audit_toml());
        assert!(vet.contains("[[audits.\"alpha\"]]"));
        assert!(vet.contains("criteria = \"source-verified\""));
        assert!(vet.contains("source hash verified offline against approved graph"));
    }
}
