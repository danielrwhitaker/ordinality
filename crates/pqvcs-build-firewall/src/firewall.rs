//! Build-firewall policy evaluation.

mod feature_graph;
mod support_crates;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::metadata::{
    parse_metadata, Metadata, NodeDep, Package, PackageDep, KIND_BUILD, KIND_NORMAL,
};
use crate::qualification::qualify_locked_graph_with_metadata;
use crate::regular_file;
use crate::toml_input::{
    inline_value, strip_comment as strip_toml_comment, unquote_key, unquote_string,
};
use crate::{FirewallError, QualificationReport};

use self::feature_graph::FeatureGraph;
use self::support_crates::{check_dev_only_support_crates, check_server_sim};
use crate::scan_targets::TRUST_CRATES;
const DEV_ONLY_SUPPORT_CRATES: [&str; 4] = [
    "pqvcs-wire-test-support",
    "pqvcs-cli-test-support",
    "pqvcs-sign-test-support",
    "pqvcs-server-sim-test-support",
];
const TEST_DOUBLE_FEATURES: [&str; 6] = [
    "test-utils",
    "test-hooks",
    "test-signer",
    "simfs",
    "sim-signer",
    "server-sim",
];
const TEST_DOUBLES: [&str; 3] = ["TestRootSigner", "SimFs", "SimSigner"];

/// Which boundary rule rejected a dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryRule {
    /// Kernel, key-store or signing on-ramp purity.
    TrustCrate,
    /// The forward-looking sans-I/O server-core boundary.
    ServerCore,
    /// The authoritative server write path, where database engines, HTTP/3 and gRPC are barred.
    AuthoritativePath,
}

/// One typed build-firewall violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A boundary crate reaches a forbidden dependency.
    ForbiddenDependency {
        /// Rule that applies.
        rule: BoundaryRule,
        /// Workspace crate whose normal/build graph was traversed.
        dependent: String,
        /// Forbidden resolved dependency.
        dependency: String,
        /// Forbidden dependency class.
        category: &'static str,
    },
    /// A workspace dependency requirement is not an exact `=` pin.
    NonExactWorkspacePin {
        /// Dependency name.
        dependency: String,
        /// Requirement as written.
        requirement: String,
        /// One-based line in the root manifest.
        line: usize,
    },
    /// A package manifest dependency requirement is not an exact `=` pin.
    NonExactDependencyPin {
        /// Workspace package containing the dependency.
        package: String,
        /// Dependency name.
        dependency: String,
        /// Resolved requirement string.
        requirement: String,
    },
    /// The approved AWS-LC provider is missing.
    MissingCryptoProvider {
        /// Provider package name.
        package: &'static str,
        /// Required exact version.
        expected: &'static str,
    },
    /// The approved AWS-LC provider has the wrong version.
    CryptoProviderVersion {
        /// Provider package name.
        package: &'static str,
        /// Required exact version.
        expected: &'static str,
        /// Resolved version.
        actual: String,
    },
    /// More than one version of an AWS-LC provider resolved.
    DuplicateCryptoProvider {
        /// Provider package name.
        package: &'static str,
        /// Sorted resolved versions.
        versions: Vec<String>,
    },
    /// A secondary cryptography implementation is reachable from production code.
    SecondaryCrypto {
        /// Workspace crate whose graph reaches it.
        dependent: String,
        /// Secondary crypto crate.
        dependency: String,
    },
    /// `pqvcs-server-sim` is reachable through a production normal/build edge.
    ServerSimInProduction {
        /// Workspace crate whose graph reaches the simulator.
        dependent: String,
    },
    /// A dev-only support crate is reachable through a production normal/build edge.
    DevOnlyCrateInProduction {
        /// Workspace crate whose graph reaches the dev-only crate.
        dependent: String,
        /// Dev-only workspace crate reached via normal/build edges.
        dependency: String,
    },
    /// A test-double feature is reachable from a production default/build edge.
    TestDoubleFeatureInRelease {
        /// Package with the offending activation.
        package: String,
        /// Test-double feature.
        feature: String,
        /// Where it was activated.
        evidence: String,
    },
    /// A test-double type or use is not guarded out of release code.
    UngatedTestDouble {
        /// Workspace package containing the source.
        package: String,
        /// Test-double type.
        double: &'static str,
        /// Source path.
        path: PathBuf,
        /// One-based line number.
        line: usize,
    },
    /// A test-double feature lacks its release compile-time refusal.
    MissingReleaseRefusal {
        /// Workspace package containing the feature or simulator.
        package: String,
        /// Test-double feature or crate.
        double: String,
    },
    /// `pqvcs-server-core` does not forbid unsafe at a crate root.
    ServerCoreUnsafe {
        /// Crate-root source path missing `#![forbid(unsafe_code)]`.
        path: PathBuf,
    },
    /// A required trust-boundary crate is absent from the workspace.
    MissingBoundaryCrate {
        /// Missing crate name.
        package: &'static str,
    },
}

impl Violation {
    /// Stable machine-readable class for CLI output and tests.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ForbiddenDependency { rule, .. } => match rule {
                BoundaryRule::TrustCrate => "ERR_TRUST_BOUNDARY",
                BoundaryRule::ServerCore => "ERR_SERVER_CORE_BOUNDARY",
                BoundaryRule::AuthoritativePath => "ERR_AUTHORITATIVE_PATH",
            },
            Self::NonExactWorkspacePin { .. } | Self::NonExactDependencyPin { .. } => {
                "ERR_NON_EXACT_PIN"
            }
            Self::MissingCryptoProvider { .. }
            | Self::CryptoProviderVersion { .. }
            | Self::DuplicateCryptoProvider { .. } => "ERR_CRYPTO_PROVIDER",
            Self::SecondaryCrypto { .. } => "ERR_SECONDARY_CRYPTO",
            Self::ServerSimInProduction { .. } => "ERR_SERVER_SIM_IN_PRODUCTION",
            Self::DevOnlyCrateInProduction { .. } => "ERR_DEV_ONLY_CRATE_IN_PRODUCTION",
            Self::TestDoubleFeatureInRelease { .. }
            | Self::UngatedTestDouble { .. }
            | Self::MissingReleaseRefusal { .. } => "ERR_TEST_DOUBLE_IN_RELEASE",
            Self::ServerCoreUnsafe { .. } => "ERR_UNSAFE_NOT_FORBIDDEN",
            Self::MissingBoundaryCrate { .. } => "ERR_BOUNDARY_CRATE_MISSING",
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// One source file supplied to the pure analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Absolute path used in cargo metadata.
    pub path: PathBuf,
    /// UTF-8 source text.
    pub text: String,
}

/// A complete firewall evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisReport {
    /// Deterministically ordered violations; empty means clean.
    pub violations: Vec<Violation>,
    /// Number of workspace crates inspected.
    pub workspace_crates: usize,
    /// Number of resolved packages in cargo metadata.
    pub resolved_packages: usize,
    /// Locked-graph qualification evidence when the workspace checker ran.
    /// Pure input analysis does not fabricate this field.
    pub qualification: Option<QualificationReport>,
}

/// Evaluates a workspace manifest, cargo-metadata JSON and source files.
pub fn analyze_workspace_inputs(
    workspace_toml: &str,
    metadata_json: &str,
    sources: &[SourceFile],
) -> Result<AnalysisReport, FirewallError> {
    let metadata = parse_metadata(metadata_json)?;
    Ok(analyze_metadata(workspace_toml, &metadata, sources))
}

fn cargo_metadata(root: &Path, all_features: bool, offline: bool) -> Result<String, FirewallError> {
    let mut args = vec!["metadata", "--format-version", "1", "--locked"];
    if all_features {
        args.push("--all-features");
    }
    if offline {
        args.push("--offline");
    }
    let output = Command::new("cargo")
        .args(&args)
        .current_dir(root)
        .output()
        .map_err(|source| FirewallError::Io {
            path: "cargo metadata".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(FirewallError::CargoMetadata {
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    String::from_utf8(output.stdout).map_err(|_| FirewallError::MetadataUtf8)
}

/// Reads and evaluates the workspace at `root` without modifying it.
pub fn check_workspace(root: &Path) -> Result<AnalysisReport, FirewallError> {
    check_workspace_with_options(root, false, None, None)
}

/// Reads and evaluates `root` offline, honoring [`crate::PRECOMPUTED_GRAPH_ENV`] if set.
pub fn check_workspace_offline(root: &Path) -> Result<AnalysisReport, FirewallError> {
    let env_path = std::env::var_os(crate::precomputed::PRECOMPUTED_GRAPH_ENV);
    check_workspace_with_options(root, true, env_path.as_deref().map(Path::new), None)
}

pub(crate) fn check_workspace_with_options(
    root: &Path,
    offline: bool,
    precomputed_bundle: Option<&Path>,
    metadata_path: Option<&Path>,
) -> Result<AnalysisReport, FirewallError> {
    let root = root.canonicalize().map_err(|source| FirewallError::Io {
        path: root.display().to_string(),
        source,
    })?;
    let (workspace_toml, qualification, metadata, preloaded) = std::thread::scope(|scope| {
        let preload_handle = scope.spawn(|| preload_workspace_crates_sources(&root));
        let inputs_and_qual = (|| -> Result<_, FirewallError> {
            let workspace_toml =
                read_string(&root.join("Cargo.toml"), regular_file::MAX_MANIFEST_BYTES)?;
            let cargo_lock =
                read_string(&root.join("Cargo.lock"), regular_file::MAX_MANIFEST_BYTES)?;
            let approved_policy = read_string(
                &root.join("supply-chain").join("approved-graph.toml"),
                regular_file::MAX_MANIFEST_BYTES,
            )?;
            let cargo_deny =
                read_string(&root.join("deny.toml"), regular_file::MAX_MANIFEST_BYTES)?;
            // `--all-features` is the conservative feature universe matching cargo-deny.
            let (metadata_json, bundle_root) = match (precomputed_bundle, metadata_path) {
                (Some(path), _) => {
                    crate::precomputed::load_metadata_for_lock(path, cargo_lock.as_bytes())?
                }
                (None, Some(path)) => (read_string(path, regular_file::MAX_METADATA_BYTES)?, None),
                (None, None) => (cargo_metadata(&root, true, offline)?, None),
            };
            let (qualification, mut metadata) = qualify_locked_graph_with_metadata(
                &cargo_lock,
                &metadata_json,
                &approved_policy,
                &cargo_deny,
            )?;
            if let Some(from_root) = bundle_root.as_deref() {
                crate::precomputed::remap_workspace_manifests(&mut metadata, from_root, &root)?;
            }
            Ok((workspace_toml, qualification, metadata))
        })();
        let preloaded = preload_handle.join().unwrap_or_default();
        let (workspace_toml, qualification, metadata) = inputs_and_qual?;
        Ok::<_, FirewallError>((workspace_toml, qualification, metadata, preloaded))
    })?;
    let sources = load_sources_indexed_with_preload(&metadata, preloaded)?;
    let mut report =
        analyze_metadata_with_sources(&workspace_toml, &metadata, SourceLookup::Indexed(&sources));
    report.qualification = Some(qualification);
    Ok(report)
}

fn read_string(path: &Path, max_bytes: u64) -> Result<String, FirewallError> {
    regular_file::read_to_string_bounded(path, max_bytes).map_err(|source| FirewallError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn is_source_scan_target(name: &str) -> bool {
    is_production_scan_target(name)
        || name == "pqvcs-server-sim"
        || DEV_ONLY_SUPPORT_CRATES.contains(&name)
}

struct LoadedSources {
    files: Vec<SourceFile>,
    scans: Vec<FileDoubleScan>,
    by_package: BTreeMap<String, (PathBuf, Vec<usize>)>,
}

#[derive(Clone, Copy)]
enum SourceLookup<'a> {
    Indexed(&'a LoadedSources),
    Slice(&'a [SourceFile]),
}

use crate::scan_targets::PRODUCTION_SCAN_TARGETS;

type PreloadedCrateSources =
    HashMap<PathBuf, Result<Vec<(SourceFile, FileDoubleScan)>, FirewallError>>;

fn load_and_scan_src_dir(
    src_dir: &Path,
) -> Result<Vec<(SourceFile, FileDoubleScan)>, FirewallError> {
    let mut pkg_paths = Vec::new();
    match fs::metadata(src_dir) {
        Ok(meta) if meta.is_dir() => collect_rs_files(src_dir, &mut pkg_paths)?,
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(FirewallError::Io {
                path: src_dir.display().to_string(),
                source,
            });
        }
    }
    pkg_paths.sort();
    pkg_paths.dedup();
    let mut out = Vec::with_capacity(pkg_paths.len());
    for path in pkg_paths {
        let text = read_string(&path, regular_file::MAX_SOURCE_BYTES)?;
        let file = SourceFile { path, text };
        let scan = scan_source_for_test_doubles(&file);
        out.push((file, scan));
    }
    Ok(out)
}

fn preload_workspace_crates_sources(root: &Path) -> PreloadedCrateSources {
    let crates_dir = root.join("crates");
    if !crates_dir.is_dir() {
        return HashMap::new();
    }
    let mut src_dirs = Vec::with_capacity(
        PRODUCTION_SCAN_TARGETS
            .len()
            .saturating_add(DEV_ONLY_SUPPORT_CRATES.len())
            .saturating_add(1),
    );
    for name in PRODUCTION_SCAN_TARGETS
        .iter()
        .chain(std::iter::once(&"pqvcs-server-sim"))
        .chain(DEV_ONLY_SUPPORT_CRATES.iter())
    {
        let crate_dir = crates_dir.join(name);
        if crate_dir.is_dir() {
            src_dirs.push(canonical_or_original(&crate_dir).join("src"));
        }
    }
    if src_dirs.is_empty() {
        return HashMap::new();
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(2)
        .min(src_dirs.len());
    if workers <= 1 {
        let mut map = HashMap::with_capacity(src_dirs.len());
        for src_dir in src_dirs {
            let res = load_and_scan_src_dir(&src_dir);
            map.insert(src_dir, res);
        }
        return map;
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let src_dirs_ref = &src_dirs;
    let next_idx_ref = &next_idx;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(move || {
                let mut part = Vec::new();
                loop {
                    let idx = next_idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(src_dir) = src_dirs_ref.get(idx) else {
                        break;
                    };
                    part.push((src_dir.clone(), load_and_scan_src_dir(src_dir)));
                }
                part
            }));
        }
        let mut map = HashMap::with_capacity(src_dirs.len());
        for handle in handles {
            if let Ok(part) = handle.join() {
                for (dir, res) in part {
                    map.insert(dir, res);
                }
            }
        }
        map
    })
}

fn load_sources_indexed_with_preload(
    metadata: &Metadata,
    mut preloaded: PreloadedCrateSources,
) -> Result<LoadedSources, FirewallError> {
    let mut files: Vec<SourceFile> = Vec::new();
    let mut scans: Vec<FileDoubleScan> = Vec::new();
    let mut path_to_index: HashMap<PathBuf, usize> = HashMap::new();
    let mut by_package = BTreeMap::new();
    let mut missing_packages: Vec<(String, PathBuf)> = Vec::new();

    for package in workspace_packages(metadata) {
        if !is_source_scan_target(&package.name) {
            continue;
        }
        let Some(dir) = Path::new(&package.manifest_path).parent() else {
            continue;
        };
        let src_dir = canonical_or_original(dir).join("src");
        if let Some(preloaded_res) = preloaded.remove(&src_dir) {
            let loaded_entries = preloaded_res?;
            let mut indices = Vec::with_capacity(loaded_entries.len());
            for (file, scan) in loaded_entries {
                let idx = if let Some(&existing) = path_to_index.get(&file.path) {
                    existing
                } else {
                    let idx = files.len();
                    path_to_index.insert(file.path.clone(), idx);
                    files.push(file);
                    scans.push(scan);
                    idx
                };
                indices.push(idx);
            }
            by_package.insert(package.id.clone(), (src_dir, indices));
        } else {
            missing_packages.push((package.id.clone(), src_dir));
        }
    }

    if !missing_packages.is_empty() {
        let mut unique_paths: Vec<PathBuf> = Vec::new();
        let mut pending_by_pkg: Vec<(String, PathBuf, Vec<usize>)> =
            Vec::with_capacity(missing_packages.len());
        let base_idx = files.len();
        for (pkg_id, src_dir) in missing_packages {
            let mut pkg_paths = Vec::new();
            match fs::metadata(&src_dir) {
                Ok(meta) if meta.is_dir() => collect_rs_files(&src_dir, &mut pkg_paths)?,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(FirewallError::Io {
                        path: src_dir.display().to_string(),
                        source,
                    });
                }
            }
            pkg_paths.sort();
            pkg_paths.dedup();
            let mut indices = Vec::with_capacity(pkg_paths.len());
            for path in pkg_paths {
                let idx = if let Some(&existing) = path_to_index.get(&path) {
                    existing
                } else {
                    let idx = base_idx.saturating_add(unique_paths.len());
                    path_to_index.insert(path.clone(), idx);
                    unique_paths.push(path);
                    idx
                };
                indices.push(idx);
            }
            pending_by_pkg.push((pkg_id, src_dir, indices));
        }

        for path in unique_paths {
            let text = read_string(&path, regular_file::MAX_SOURCE_BYTES)?;
            let file = SourceFile { path, text };
            scans.push(scan_source_for_test_doubles(&file));
            files.push(file);
        }
        for (pkg_id, src_dir, indices) in pending_by_pkg {
            by_package.insert(pkg_id, (src_dir, indices));
        }
    }

    Ok(LoadedSources {
        files,
        scans,
        by_package,
    })
}

#[cfg(test)]
fn load_sources(metadata: &Metadata) -> Result<Vec<SourceFile>, FirewallError> {
    let mut loaded = load_sources_indexed_with_preload(metadata, HashMap::new())?.files;
    loaded.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(loaded)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), FirewallError> {
    let entries = fs::read_dir(dir).map_err(|source| FirewallError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| FirewallError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| FirewallError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if file_type.is_dir() {
            collect_rs_files(&path, out)?;
        } else if file_type.is_file() && path.extension() == Some(std::ffi::OsStr::new("rs")) {
            out.push(path);
        }
    }
    Ok(())
}

fn analyze_metadata(
    workspace_toml: &str,
    metadata: &Metadata,
    sources: &[SourceFile],
) -> AnalysisReport {
    analyze_metadata_with_sources(workspace_toml, metadata, SourceLookup::Slice(sources))
}

fn analyze_metadata_with_sources(
    workspace_toml: &str,
    metadata: &Metadata,
    sources: SourceLookup<'_>,
) -> AnalysisReport {
    let (mut violations, test_double_violations) = std::thread::scope(|scope| {
        let td_handle = scope.spawn(|| check_test_doubles(metadata, sources));
        let reachability = compute_workspace_reachability(metadata);
        let mut violations = Vec::new();
        violations.extend(check_workspace_pins(workspace_toml));
        violations.extend(check_dependency_pins(metadata));
        violations.extend(check_crypto_provider(metadata, &reachability));
        violations.extend(check_hosted_database_boundary(metadata));
        violations.extend(check_trust_boundaries(metadata, &reachability));
        violations.extend(check_server_core(metadata, &reachability, sources));
        violations.extend(check_server_sim(metadata, &reachability, sources));
        violations.extend(check_dev_only_support_crates(
            metadata,
            &reachability,
            sources,
        ));
        let td = td_handle
            .join()
            .unwrap_or_else(|_| check_test_doubles(metadata, sources));
        (violations, td)
    });
    violations.extend(test_double_violations);
    AnalysisReport {
        violations,
        workspace_crates: metadata.workspace_members.len(),
        resolved_packages: metadata.nodes.len(),
        qualification: None,
    }
}

fn workspace_packages(metadata: &Metadata) -> Vec<&Package> {
    metadata
        .workspace_members
        .iter()
        .filter_map(|id| metadata.packages.get(id))
        .collect()
}

fn workspace_package<'a>(metadata: &'a Metadata, name: &str) -> Option<&'a Package> {
    workspace_packages(metadata)
        .into_iter()
        .find(|package| package.name == name)
}

fn forbidden_trust_category(name: &str) -> Option<&'static str> {
    match name {
        "tokio" | "async-std" | "smol" | "hyper" | "reqwest" | "axum" | "tonic" | "h3"
        | "quinn" => Some("networking/async runtime"),
        "serde" | "serde_json" | "serde_core" => Some("general serialization"),
        "rusqlite" | "sqlx" | "sled" | "rocksdb" | "redb" | "diesel" | "libsqlite3-sys"
        | "postgres" => Some("database"),
        _ => None,
    }
}

fn forbidden_server_core_category(name: &str) -> Option<&'static str> {
    if name.starts_with("tokio") {
        return Some("Tokio/async runtime");
    }
    match name {
        "hyper" | "hyper-util" | "reqwest" | "axum" | "tonic" | "h3" | "quinn" | "rustls"
        | "async-std" | "smol" => Some("network"),
        "rusqlite" | "sqlx" | "sled" | "rocksdb" | "redb" | "diesel" | "libsqlite3-sys"
        | "postgres" => Some("database"),
        "rustix" | "cap-std" | "fs-err" | "tempfile" | "async-fs" | "tokio-fs" => {
            Some("filesystem")
        }
        _ => None,
    }
}

fn is_database_or_rpc(name: &str) -> bool {
    matches!(
        name,
        "rusqlite"
            | "sqlx"
            | "sled"
            | "rocksdb"
            | "redb"
            | "diesel"
            | "libsqlite3-sys"
            | "postgres"
            | "h3"
            | "quinn"
            | "tonic"
    )
}

fn is_secondary_crypto(name: &str) -> bool {
    name.starts_with("pqcrypto")
        || name.starts_with("libcrux")
        || matches!(
            name,
            "aes"
                | "aes-gcm"
                | "aes-soft"
                | "argon2"
                | "bcrypt"
                | "blake2"
                | "blake3"
                | "blowfish"
                | "botan"
                | "botan-sys"
                | "boring"
                | "boring-sys"
                | "camellia"
                | "cast5"
                | "cbc"
                | "cfb-mode"
                | "chacha20poly1305"
                | "cmac"
                | "crystals-dilithium"
                | "ctr"
                | "curve25519-dalek"
                | "curve448"
                | "des"
                | "dilithium"
                | "ecb"
                | "ecdsa"
                | "ed25519"
                | "ed25519-dalek"
                | "ed448"
                | "fips203"
                | "fips204"
                | "fips205"
                | "hkdf"
                | "hmac"
                | "idea"
                | "k256"
                | "libsodium-sys"
                | "mbedtls"
                | "md-5"
                | "md5"
                | "ml-dsa"
                | "ml-kem"
                | "ofb"
                | "oqs"
                | "oqs-sys"
                | "openssl"
                | "openssl-sys"
                | "p256"
                | "p384"
                | "p521"
                | "pbkdf2"
                | "pmac"
                | "poly1305"
                | "polyval"
                | "rc2"
                | "ring"
                | "ripemd"
                | "rsa"
                | "scrypt"
                | "secp256k1"
                | "serpent"
                | "sha1"
                | "sha1-checked"
                | "sha2"
                | "sha3"
                | "slh-dsa"
                | "sm3"
                | "sm4"
                | "sodiumoxide"
                | "streebog"
                | "twofish"
                | "whirlpool"
                | "wolfssl"
                | "x25519-dalek"
                | "x448"
        )
}

fn reachable_normal_build<'a>(metadata: &'a Metadata, root: &'a str) -> BTreeSet<&'a str> {
    let mut seen = BTreeSet::from([root]);
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if let Some(node) = metadata.nodes.get(id) {
            for dep in &node.deps {
                if dep.kinds & (KIND_NORMAL | KIND_BUILD) != 0 && seen.insert(dep.pkg.as_str()) {
                    stack.push(dep.pkg.as_str());
                }
            }
        }
    }
    seen
}

fn compute_workspace_reachability(metadata: &Metadata) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut map = BTreeMap::new();
    for id in &metadata.workspace_members {
        map.insert(id.as_str(), reachable_normal_build(metadata, id.as_str()));
    }
    map
}

fn reachable_names_from<'a>(
    metadata: &'a Metadata,
    reachable: &BTreeSet<&'a str>,
) -> BTreeMap<&'a str, &'a str> {
    reachable
        .iter()
        .filter_map(|&id| {
            metadata
                .packages
                .get(id)
                .map(|package| (package.name.as_str(), id))
        })
        .collect()
}

fn allowed_trust_workspace_dependency(trust: &str, dependency: &str) -> bool {
    TRUST_CRATES.contains(&trust)
        && (dependency == trust
            || (trust != "pqvcs-kernel-primitives" && dependency == "pqvcs-path-guard")
            || (trust != "pqvcs-kernel-primitives" && dependency == "pqvcs-kernel-primitives")
            || (trust == "pqvcs-sign" && dependency == "pqvcs-keystore"))
}

fn check_trust_boundaries(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for trust in TRUST_CRATES {
        let Some(root) = workspace_package(metadata, trust) else {
            out.push(Violation::MissingBoundaryCrate { package: trust });
            continue;
        };
        let empty = BTreeSet::new();
        let reachable = reachability.get(root.id.as_str()).unwrap_or(&empty);
        let mut forbidden_workspace = BTreeSet::new();
        for &id in reachable {
            let Some(package) = metadata.packages.get(id) else {
                continue;
            };
            if metadata.workspace_members.contains(id)
                && !allowed_trust_workspace_dependency(trust, &package.name)
            {
                forbidden_workspace.insert(package.name.clone());
            }
        }
        for name in forbidden_workspace {
            out.push(Violation::ForbiddenDependency {
                rule: BoundaryRule::TrustCrate,
                dependent: trust.to_owned(),
                dependency: name,
                category: "workspace layering",
            });
        }
        for (name, _) in reachable_names_from(metadata, reachable) {
            if let Some(category) = forbidden_trust_category(name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::TrustCrate,
                    dependent: trust.to_owned(),
                    dependency: name.to_owned(),
                    category,
                });
            }
        }
    }
    out
}

fn scoped_postgres_crypto_parents(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "hmac" | "sha2" | "md-5" => Some(&["postgres-protocol"]),
        "chacha20" => Some(&["rand"]),
        "openssl" => Some(&["native-tls"]),
        "openssl-sys" => Some(&["native-tls", "openssl"]),
        _ => None,
    }
}

/// ring is admitted only as the inert, feature-disabled optional edge of
/// rustls-webpki: cargo metadata's resolve graph cannot prune disabled
/// optional dependency edges, while `cargo tree -e normal` confirms ring is
/// never compiled because neither the `ring` feature of rustls-webpki nor any
/// rustls ring provider is enabled anywhere in the workspace. Any additional
/// production inbound parent, or ring appearing for any other dependent,
/// remains a secondary-cryptography violation.
fn is_inert_webpki_ring(
    metadata: &Metadata,
    production_reachable: &BTreeSet<&str>,
    package_id: &str,
    name: &str,
) -> bool {
    if name != "ring" {
        return false;
    }
    let mut inbound = 0_usize;
    for (parent_id, node) in &metadata.nodes {
        if !production_reachable.contains(parent_id.as_str())
            || !node.deps.iter().any(|edge| edge.pkg == package_id)
        {
            continue;
        }
        inbound = inbound.saturating_add(1);
        let Some(parent) = metadata.packages.get(parent_id) else {
            return false;
        };
        if parent.name != "rustls-webpki" {
            return false;
        }
    }
    inbound != 0
}

fn is_scoped_postgres_crypto(
    metadata: &Metadata,
    production_reachable: &BTreeSet<&str>,
    package_id: &str,
    name: &str,
) -> bool {
    let Some(allowed_parents) = scoped_postgres_crypto_parents(name) else {
        return false;
    };
    let mut inbound = 0_usize;
    for (parent_id, node) in &metadata.nodes {
        if !production_reachable.contains(parent_id.as_str())
            || !node.deps.iter().any(|edge| edge.pkg == package_id)
        {
            continue;
        }
        inbound = inbound.saturating_add(1);
        let Some(parent) = metadata.packages.get(parent_id) else {
            return false;
        };
        if !allowed_parents.contains(&parent.name.as_str()) {
            return false;
        }
    }
    inbound != 0
}

fn check_hosted_database_boundary(metadata: &Metadata) -> Vec<Violation> {
    const POSTGRES_IMPLEMENTATION: [&str; 7] = [
        "postgres",
        "postgres-native-tls",
        "native-tls",
        "tokio-native-tls",
        "tokio-postgres",
        "postgres-protocol",
        "postgres-types",
    ];
    const HOSTED_STORE_DIRECT: [&str; 3] = ["postgres", "postgres-native-tls", "native-tls"];

    let mut out = Vec::new();
    for package in workspace_packages(metadata) {
        for dep in package
            .dependencies
            .iter()
            .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0)
        {
            let Some(resolved) = resolved_dependency_package(metadata, package, dep) else {
                continue;
            };
            if !POSTGRES_IMPLEMENTATION.contains(&resolved.name.as_str()) {
                continue;
            }
            let allowed = package.name == "pqvcs-hosted-store"
                && HOSTED_STORE_DIRECT.contains(&resolved.name.as_str());
            if !allowed {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::AuthoritativePath,
                    dependent: package.name.clone(),
                    dependency: resolved.name.clone(),
                    category: "hosted PostgreSQL implementation",
                });
            }
        }
    }
    out
}

fn check_crypto_provider(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for (package, expected) in [("aws-lc-rs", "1.19.0"), ("aws-lc-sys", "0.47.0")] {
        let versions: BTreeSet<&str> = metadata
            .nodes
            .keys()
            .filter_map(|id| metadata.packages.get(id))
            .filter(|p| p.name == package)
            .map(|p| p.version.as_str())
            .collect();
        if versions.is_empty() {
            out.push(Violation::MissingCryptoProvider { package, expected });
        } else if versions.len() > 1 {
            out.push(Violation::DuplicateCryptoProvider {
                package,
                versions: versions.iter().map(|v| (*v).to_owned()).collect(),
            });
        } else if let Some(actual) = versions.iter().next()
            && *actual != expected
        {
            out.push(Violation::CryptoProviderVersion {
                package,
                expected,
                actual: (*actual).to_owned(),
            });
        }
    }

    let empty = BTreeSet::new();
    for root in workspace_packages(metadata) {
        if root.name == "pqvcs-server-sim" {
            continue;
        }
        let production_reachable = reachability.get(root.id.as_str()).unwrap_or(&empty);
        for (name, id) in reachable_names_from(metadata, production_reachable) {
            let controlled_crypto = is_secondary_crypto(name) || name == "chacha20";
            let allowed_crypto =
                is_scoped_postgres_crypto(metadata, production_reachable, id, name)
                    || is_inert_webpki_ring(metadata, production_reachable, id, name)
                    || (name == "chacha20" && root.name == "pqvcs-cli-test-support");
            if controlled_crypto && !allowed_crypto {
                out.push(Violation::SecondaryCrypto {
                    dependent: root.name.clone(),
                    dependency: name.to_owned(),
                });
            }
        }
    }
    out
}

fn check_dependency_pins(metadata: &Metadata) -> Vec<Violation> {
    let mut out = Vec::new();
    for package in workspace_packages(metadata) {
        for dep in &package.dependencies {
            if dep.source.is_some() && !dep.req.starts_with('=') {
                out.push(Violation::NonExactDependencyPin {
                    package: package.name.clone(),
                    dependency: dep.package.clone(),
                    requirement: dep.req.clone(),
                });
            }
        }
    }
    out
}

fn check_workspace_pins(toml: &str) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut in_dependencies = false;
    for (line_index, raw) in toml.lines().enumerate() {
        let line_number = line_index.saturating_add(1);
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_dependencies = line == "[workspace.dependencies]";
            continue;
        }
        if !in_dependencies {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let dependency = unquote_key(key);
        let value = value.trim();
        let (external, requirement) = if value.starts_with('{') {
            let has_path = inline_value(value, "path").is_some();
            (
                !has_path,
                inline_value(value, "version").and_then(unquote_string),
            )
        } else {
            (true, unquote_string(value))
        };
        if !external {
            continue;
        }
        let requirement = requirement.unwrap_or_else(|| "<missing>".to_owned());
        if !requirement.starts_with('=') {
            out.push(Violation::NonExactWorkspacePin {
                dependency,
                requirement,
                line: line_number,
            });
        }
    }
    out
}

fn is_test_double_feature(name: &str) -> bool {
    TEST_DOUBLE_FEATURES.contains(&name)
}

fn dependency_key(dep: &PackageDep) -> &str {
    dep.rename.as_deref().unwrap_or(&dep.package)
}

#[cfg(test)]
fn release_dependency<'a>(package: &'a Package, key: &str) -> Option<&'a PackageDep> {
    package
        .dependencies
        .iter()
        .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0)
        .find(|dep| dependency_key(dep) == key)
}

fn resolved_edge<'a>(
    metadata: &'a Metadata,
    package: &Package,
    dep: &PackageDep,
) -> Option<&'a NodeDep> {
    let edge_name = dependency_key(dep).replace('-', "_");
    metadata
        .nodes
        .get(&package.id)?
        .deps
        .iter()
        .filter(|edge| edge.kinds & (KIND_NORMAL | KIND_BUILD) != 0)
        .find(|edge| edge.name == edge_name)
}

fn resolved_dependency_package<'a>(
    metadata: &'a Metadata,
    package: &Package,
    dep: &PackageDep,
) -> Option<&'a Package> {
    metadata
        .packages
        .get(&resolved_edge(metadata, package, dep)?.pkg)
}

fn production_source_slice(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut search_from = 0_usize;
    while let Some(rel) = text.get(search_from..).and_then(|s| s.find("#[cfg(test)]")) {
        let pos = search_from.saturating_add(rel);
        let line_start = bytes
            .get(..pos)
            .and_then(|prefix| prefix.iter().rposition(|&b| b == b'\n'))
            .map_or(0, |nl| nl.saturating_add(1));
        let before = text.get(line_start..pos).unwrap_or("");
        if before.trim_start().is_empty() {
            return text.get(..line_start).unwrap_or(text);
        }
        search_from = pos.saturating_add("#[cfg(test)]".len());
    }
    text
}

fn has_nearby_test_gate(lines: &[(usize, &str)], position: usize) -> bool {
    let start = position.saturating_sub(4);
    lines
        .iter()
        .skip(start)
        .take(5)
        .any(|(_, line)| line.contains("#[cfg(all(debug_assertions") && line.contains("test"))
}

fn canonical_or_original(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn crate_source_files<'a>(package: &Package, sources: SourceLookup<'a>) -> Vec<&'a SourceFile> {
    match sources {
        SourceLookup::Indexed(loaded) => loaded
            .by_package
            .get(&package.id)
            .map(|(_, indices)| {
                indices
                    .iter()
                    .filter_map(|&idx| loaded.files.get(idx))
                    .collect()
            })
            .unwrap_or_default(),
        SourceLookup::Slice(slice) => {
            let Some(dir) = Path::new(&package.manifest_path).parent() else {
                return Vec::new();
            };
            let src_dir = canonical_or_original(dir).join("src");
            slice
                .iter()
                .filter(|source| source.path.starts_with(&src_dir))
                .collect()
        }
    }
}

fn is_production_scan_target(name: &str) -> bool {
    PRODUCTION_SCAN_TARGETS.contains(&name)
}

struct FileDoubleScan {
    found: [bool; TEST_DOUBLES.len()],
    ungated_lines: [Vec<usize>; TEST_DOUBLES.len()],
}

fn contains_any_test_double_candidate(text: &str) -> bool {
    // Every entry in TEST_DOUBLES ("TestRootSigner", "SimFs", "SimSigner") contains "Si".
    // Using str::find('S') delegates to libcore's compiled memchr even in debug builds.
    let bytes = text.as_bytes();
    let mut pos = 0_usize;
    let mut rest = text;
    while let Some(rel) = rest.find('S') {
        let abs = pos.saturating_add(rel);
        let next_pos = abs.saturating_add(1);
        if bytes.get(next_pos) == Some(&b'i') {
            if let Some(tail) = bytes.get(abs..)
                && (tail.starts_with(b"SimFs") || tail.starts_with(b"SimSigner"))
            {
                return true;
            }
            if abs >= 8
                && bytes
                    .get(abs.saturating_sub(8)..)
                    .is_some_and(|tail| tail.starts_with(b"TestRootSigner"))
            {
                return true;
            }
        }
        pos = next_pos;
        let Some(next_rest) = rest.get(rel.saturating_add(1)..) else {
            break;
        };
        rest = next_rest;
    }
    false
}

fn scan_source_for_test_doubles(source: &SourceFile) -> FileDoubleScan {
    let mut found = [false; TEST_DOUBLES.len()];
    let mut ungated_lines: [Vec<usize>; TEST_DOUBLES.len()] = std::array::from_fn(|_| Vec::new());

    if !contains_any_test_double_candidate(&source.text) {
        return FileDoubleScan {
            found,
            ungated_lines,
        };
    }

    let prod = production_source_slice(&source.text);
    if !contains_any_test_double_candidate(prod) {
        return FileDoubleScan {
            found,
            ungated_lines,
        };
    }

    let has_test_root = prod.contains("TestRootSigner");
    let has_sim_fs = prod.contains("SimFs");
    let has_sim_signer = prod.contains("SimSigner");
    let matched = [has_test_root, has_sim_fs, has_sim_signer];
    let lines: Vec<(usize, &str)> = prod
        .lines()
        .enumerate()
        .map(|(index, line)| (index.saturating_add(1), line))
        .collect();
    for (position, (line_number, line)) in lines.iter().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for (((double, is_matched), found_slot), ungated_slot) in TEST_DOUBLES
            .iter()
            .zip(matched)
            .zip(found.iter_mut())
            .zip(ungated_lines.iter_mut())
        {
            if !is_matched || !line.contains(double) {
                continue;
            }
            *found_slot = true;
            if !has_nearby_test_gate(&lines, position) {
                ungated_slot.push(*line_number);
            }
        }
    }

    FileDoubleScan {
        found,
        ungated_lines,
    }
}

fn check_test_doubles(metadata: &Metadata, sources: SourceLookup<'_>) -> Vec<Violation> {
    let mut out = Vec::new();
    let feature_graph = FeatureGraph::build(metadata);
    let pre_scanned = match sources {
        SourceLookup::Indexed(loaded) => Some(loaded.scans.as_slice()),
        SourceLookup::Slice(_) => None,
    };

    for package in workspace_packages(metadata) {
        if !is_production_scan_target(&package.name) {
            continue;
        }

        for (feature, evidence) in feature_graph.feature_test_double_hits(package) {
            out.push(Violation::TestDoubleFeatureInRelease {
                package: package.name.clone(),
                feature,
                evidence,
            });
        }

        let crate_sources = crate_source_files(package, sources);
        let mut found_doubles = [false; TEST_DOUBLES.len()];
        let mut ungated_by_double: [Vec<Violation>; TEST_DOUBLES.len()] =
            std::array::from_fn(|_| Vec::new());

        match (sources, pre_scanned) {
            (SourceLookup::Indexed(loaded), Some(scans)) => {
                if let Some((_, indices)) = loaded.by_package.get(&package.id) {
                    for &idx in indices {
                        let (Some(source), Some(scan)) = (loaded.files.get(idx), scans.get(idx))
                        else {
                            continue;
                        };
                        for (((double, &found_here), found_slot), (lines, ungated)) in TEST_DOUBLES
                            .iter()
                            .zip(scan.found.iter())
                            .zip(found_doubles.iter_mut())
                            .zip(scan.ungated_lines.iter().zip(ungated_by_double.iter_mut()))
                        {
                            if found_here {
                                *found_slot = true;
                            }
                            for &line_number in lines {
                                ungated.push(Violation::UngatedTestDouble {
                                    package: package.name.clone(),
                                    double,
                                    path: source.path.clone(),
                                    line: line_number,
                                });
                            }
                        }
                    }
                }
            }
            _ => {
                for source in &crate_sources {
                    let scan = scan_source_for_test_doubles(source);
                    for (((double, &found_here), found_slot), (lines, ungated)) in TEST_DOUBLES
                        .iter()
                        .zip(scan.found.iter())
                        .zip(found_doubles.iter_mut())
                        .zip(scan.ungated_lines.iter().zip(ungated_by_double.iter_mut()))
                    {
                        if found_here {
                            *found_slot = true;
                        }
                        for &line_number in lines {
                            ungated.push(Violation::UngatedTestDouble {
                                package: package.name.clone(),
                                double,
                                path: source.path.clone(),
                                line: line_number,
                            });
                        }
                    }
                }
            }
        }

        for ((double, found), ungated) in TEST_DOUBLES
            .iter()
            .zip(found_doubles)
            .zip(ungated_by_double)
        {
            out.extend(ungated);
            if found {
                for feature in package
                    .features
                    .keys()
                    .filter(|f| is_test_double_feature(f))
                {
                    let escaped = format!("feature = \"{feature}\"");
                    let has_refusal = crate_sources.iter().any(|source| {
                        source.text.contains("not(debug_assertions)")
                            && source.text.contains("compile_error!")
                            && source.text.contains(&escaped)
                    });
                    if !has_refusal {
                        out.push(Violation::MissingReleaseRefusal {
                            package: package.name.clone(),
                            double: (*double).to_owned(),
                        });
                    }
                }
            }
        }
    }
    out
}

fn check_server_core(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
    sources: SourceLookup<'_>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    let empty = BTreeSet::new();
    for crate_name in [
        "pqvcs-path-guard",
        "pqvcs-server-admission",
        "pqvcs-server-concealment",
        "pqvcs-server-error",
        "pqvcs-server-foundation",
        "pqvcs-server-governance",
        "pqvcs-server-hosted",
        "pqvcs-server-identity",
        "pqvcs-server-ops",
        "pqvcs-server-proofs",
        "pqvcs-server-qualification",
        "pqvcs-wire",
        "pqvcs-wire-proofs",
    ] {
        let Some(core) = workspace_package(metadata, crate_name) else {
            continue;
        };
        let reachable = reachability.get(core.id.as_str()).unwrap_or(&empty);
        for (name, _) in reachable_names_from(metadata, reachable) {
            if is_database_or_rpc(name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::AuthoritativePath,
                    dependent: core.name.clone(),
                    dependency: name.to_owned(),
                    category: "database/HTTP3/gRPC",
                });
            } else if let Some(category) = forbidden_server_core_category(name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::ServerCore,
                    dependent: core.name.clone(),
                    dependency: name.to_owned(),
                    category,
                });
            }
        }

        let mut roots = Vec::new();
        let src_dir = match sources {
            SourceLookup::Indexed(loaded) => {
                loaded.by_package.get(&core.id).map(|(d, _)| d.clone())
            }
            SourceLookup::Slice(_) => None,
        }
        .or_else(|| {
            Path::new(&core.manifest_path)
                .parent()
                .map(|dir| canonical_or_original(dir).join("src"))
        });
        let crate_sources = crate_source_files(core, sources);
        if let Some(dir) = &src_dir {
            for name in ["lib.rs", "main.rs"] {
                let path = dir.join(name);
                if let Some(&source) = crate_sources.iter().find(|source| source.path == path) {
                    roots.push((path, source));
                }
            }
        }
        if roots.is_empty()
            && let Some(dir) = &src_dir
        {
            out.push(Violation::ServerCoreUnsafe {
                path: dir.join("lib.rs"),
            });
        }
        for (path, source) in roots {
            let has_forbid = source.text.contains("#![forbid(unsafe_code)]")
                || source
                    .text
                    .chars()
                    .filter(|ch| !ch.is_whitespace())
                    .collect::<String>()
                    .contains("#![forbid(unsafe_code)]");
            if !has_forbid {
                out.push(Violation::ServerCoreUnsafe { path });
            }
        }
    }
    if let Some(server) = workspace_package(metadata, "pqvcs-server") {
        let reachable = reachability.get(server.id.as_str()).unwrap_or(&empty);
        for (name, _) in reachable_names_from(metadata, reachable) {
            if is_database_or_rpc(name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::AuthoritativePath,
                    dependent: server.name.clone(),
                    dependency: name.to_owned(),
                    category: "database/HTTP3/gRPC",
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
