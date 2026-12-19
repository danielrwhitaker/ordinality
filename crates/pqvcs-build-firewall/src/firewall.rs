//! Build-firewall policy evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::metadata::{
    parse_metadata, Metadata, NodeDep, Package, PackageDep, KIND_BUILD, KIND_NORMAL,
};
use crate::toml_input::{
    inline_value, strip_comment as strip_toml_comment, unquote_key, unquote_string,
};
use crate::{qualify_locked_graph, FirewallError, QualificationReport};

const TRUST_CRATES: [&str; 3] = ["pqvcs-kernel", "pqvcs-keystore", "pqvcs-sign"];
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
///
/// Locked dependency qualification deliberately completes before source-tree
/// scanning or boundary analysis. If it refuses, the typed refusal is returned
/// before any later workspace-open-like effect in this checker. The metadata
/// probe is `--locked`; callers that require offline input acquisition can call
/// [`check_workspace_offline`].
pub fn check_workspace(root: &Path) -> Result<AnalysisReport, FirewallError> {
    check_workspace_with_options(root, false)
}

/// Reads and evaluates the workspace at `root` offline without modifying it.
///
/// Behaves identically to [`check_workspace`], except Cargo metadata acquisition
/// is invoked with `--offline` in addition to `--locked`.
pub fn check_workspace_offline(root: &Path) -> Result<AnalysisReport, FirewallError> {
    check_workspace_with_options(root, true)
}

fn check_workspace_with_options(
    root: &Path,
    offline: bool,
) -> Result<AnalysisReport, FirewallError> {
    let root = root.canonicalize().map_err(|source| FirewallError::Io {
        path: root.display().to_string(),
        source,
    })?;
    let manifest_path = root.join("Cargo.toml");
    let workspace_toml = read_string(&manifest_path)?;
    let cargo_lock = read_string(&root.join("Cargo.lock"))?;
    let approved_policy = read_string(&root.join("supply-chain").join("approved-graph.toml"))?;
    let cargo_deny = read_string(&root.join("deny.toml"))?;
    // `--all-features` is the conservative feature universe: Cargo feature
    // activation is additive, so a graph qualified there qualifies every
    // smaller feature selection checked by the scripts. It also matches the
    // cargo-deny `[graph] all-features = true` ruling.
    let metadata_json = cargo_metadata(&root, true, offline)?;
    let qualification =
        qualify_locked_graph(&cargo_lock, &metadata_json, &approved_policy, &cargo_deny)?;

    let sources = load_sources(&root)?;
    let mut report = analyze_workspace_inputs(&workspace_toml, &metadata_json, &sources)?;
    report.qualification = Some(qualification);
    Ok(report)
}

fn read_string(path: &Path) -> Result<String, FirewallError> {
    fs::read_to_string(path).map_err(|source| FirewallError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn load_sources(root: &Path) -> Result<Vec<SourceFile>, FirewallError> {
    let mut files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut files)?;
    files.sort();
    let mut sources = Vec::new();
    for path in files {
        sources.push(SourceFile {
            text: read_string(&path)?,
            path,
        });
    }
    Ok(sources)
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
    let mut violations = Vec::new();
    violations.extend(check_workspace_pins(workspace_toml));
    violations.extend(check_dependency_pins(metadata));
    violations.extend(check_crypto_provider(metadata));
    violations.extend(check_hosted_database_boundary(metadata));
    violations.extend(check_trust_boundaries(metadata));
    violations.extend(check_server_core(metadata, sources));
    violations.extend(check_server_sim(metadata, sources));
    violations.extend(check_test_doubles(metadata, sources));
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

fn reachable_normal_build(metadata: &Metadata, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::from([root.to_owned()]);
    let mut stack = vec![root.to_owned()];
    while let Some(id) = stack.pop() {
        if let Some(node) = metadata.nodes.get(&id) {
            for dep in &node.deps {
                if dep.kinds & (KIND_NORMAL | KIND_BUILD) != 0 && seen.insert(dep.pkg.clone()) {
                    stack.push(dep.pkg.clone());
                }
            }
        }
    }
    seen
}

fn reachable_names(metadata: &Metadata, root: &Package) -> BTreeMap<String, String> {
    reachable_normal_build(metadata, &root.id)
        .into_iter()
        .filter_map(|id| {
            metadata
                .packages
                .get(&id)
                .map(|package| (package.name.clone(), id))
        })
        .collect()
}

fn allowed_trust_workspace_dependency(trust: &str, dependency: &str) -> bool {
    match trust {
        "pqvcs-kernel" => dependency == trust,
        "pqvcs-keystore" => dependency == trust || dependency == "pqvcs-kernel",
        "pqvcs-sign" => {
            dependency == trust || dependency == "pqvcs-kernel" || dependency == "pqvcs-keystore"
        }
        _ => false,
    }
}

fn check_trust_boundaries(metadata: &Metadata) -> Vec<Violation> {
    let mut out = Vec::new();
    for trust in TRUST_CRATES {
        let Some(root) = workspace_package(metadata, trust) else {
            out.push(Violation::MissingBoundaryCrate { package: trust });
            continue;
        };
        let reachable = reachable_normal_build(metadata, &root.id);
        let mut forbidden_workspace = BTreeSet::new();
        for id in &reachable {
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
        for (name, _) in reachable_names(metadata, root) {
            if let Some(category) = forbidden_trust_category(&name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::TrustCrate,
                    dependent: trust.to_owned(),
                    dependency: name,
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

fn is_scoped_postgres_crypto(
    metadata: &Metadata,
    production_reachable: &BTreeSet<String>,
    package_id: &str,
    name: &str,
) -> bool {
    let Some(allowed_parents) = scoped_postgres_crypto_parents(name) else {
        return false;
    };
    let mut inbound = 0_usize;
    for (parent_id, node) in &metadata.nodes {
        if !production_reachable.contains(parent_id)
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

fn check_crypto_provider(metadata: &Metadata) -> Vec<Violation> {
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
        } else if let Some(actual) = versions.iter().next() {
            if *actual != expected {
                out.push(Violation::CryptoProviderVersion {
                    package,
                    expected,
                    actual: (*actual).to_owned(),
                });
            }
        }
    }

    for root in workspace_packages(metadata) {
        if root.name == "pqvcs-server-sim" {
            continue;
        }
        let production_reachable = reachable_normal_build(metadata, &root.id);
        for (name, id) in reachable_names(metadata, root) {
            let controlled_crypto = is_secondary_crypto(&name) || name == "chacha20";
            let allowed_crypto =
                is_scoped_postgres_crypto(metadata, &production_reachable, &id, &name)
                    || (name == "chacha20" && root.name == "pqvcs-bench");
            if controlled_crypto && !allowed_crypto {
                out.push(Violation::SecondaryCrypto {
                    dependent: root.name.clone(),
                    dependency: name,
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

#[derive(Debug, Default)]
struct FeatureActivation {
    packages: BTreeMap<String, BTreeSet<String>>,
    features: BTreeMap<(String, String), BTreeSet<String>>,
    dependencies: BTreeMap<(String, String), BTreeSet<String>>,
}

fn insert_activation<K>(
    map: &mut BTreeMap<K, BTreeSet<String>>,
    key: K,
    evidence: &BTreeSet<String>,
) -> bool
where
    K: Ord,
{
    let existed = map.contains_key(&key);
    let values = map.entry(key).or_default();
    let before = values.len();
    values.extend(evidence.iter().cloned());
    !existed || values.len() != before
}

fn activate_dependency(
    metadata: &Metadata,
    activation: &mut FeatureActivation,
    package: &Package,
    key: &str,
    evidence: &BTreeSet<String>,
) -> bool {
    let Some(dep) = release_dependency(package, key) else {
        return false;
    };
    if resolved_dependency_package(metadata, package, dep).is_none() {
        return false;
    }
    insert_activation(
        &mut activation.dependencies,
        (package.id.clone(), key.to_owned()),
        evidence,
    )
}

fn dependency_edge_evidence(
    activation: &FeatureActivation,
    root: &Package,
    package: &Package,
    dep: &PackageDep,
) -> BTreeSet<String> {
    if package.id == root.id {
        BTreeSet::from([format!("normal/build dependency {}", dep.package)])
    } else {
        activation
            .packages
            .get(&package.id)
            .cloned()
            .unwrap_or_default()
    }
}

fn expand_active_features(metadata: &Metadata, activation: &mut FeatureActivation) -> bool {
    let mut changed = false;
    let active_features = activation
        .features
        .iter()
        .map(|(key, evidence)| (key.clone(), evidence.clone()))
        .collect::<Vec<_>>();
    for ((package_id, feature), evidence) in active_features {
        let Some(package) = metadata.packages.get(&package_id) else {
            continue;
        };
        let Some(items) = package.features.get(&feature) else {
            continue;
        };
        for item in items {
            if let Some((dependency, dep_feature)) = item.split_once('/') {
                let (key, weak) = dependency
                    .strip_suffix('?')
                    .map_or((dependency, false), |key| (key, true));
                if !weak {
                    changed |= activate_dependency(metadata, activation, package, key, &evidence);
                }
                let active = activation
                    .dependencies
                    .contains_key(&(package.id.clone(), key.to_owned()));
                let target = if !weak || active {
                    release_dependency(package, key)
                        .and_then(|dep| resolved_dependency_package(metadata, package, dep))
                } else {
                    None
                };
                if let Some(target) = target {
                    changed |= insert_activation(
                        &mut activation.features,
                        (target.id.clone(), dep_feature.to_owned()),
                        &evidence,
                    );
                }
            } else if let Some(key) = item.strip_prefix("dep:") {
                changed |= activate_dependency(metadata, activation, package, key, &evidence);
            } else {
                changed |= insert_activation(
                    &mut activation.features,
                    (package.id.clone(), item.clone()),
                    &evidence,
                );
            }
        }
    }
    changed
}

fn apply_active_dependencies(metadata: &Metadata, activation: &mut FeatureActivation) -> bool {
    let mut changed = false;
    let active_dependencies = activation
        .dependencies
        .iter()
        .map(|(key, evidence)| (key.clone(), evidence.clone()))
        .collect::<Vec<_>>();
    for ((package_id, key), evidence) in active_dependencies {
        let Some(package) = metadata.packages.get(&package_id) else {
            continue;
        };
        let Some(dep) = release_dependency(package, &key) else {
            continue;
        };
        let Some(target) = resolved_dependency_package(metadata, package, dep) else {
            continue;
        };
        changed |= insert_activation(&mut activation.packages, target.id.clone(), &evidence);
        for feature in &dep.features {
            changed |= insert_activation(
                &mut activation.features,
                (target.id.clone(), feature.clone()),
                &evidence,
            );
        }
        if dep.uses_default_features && target.features.contains_key("default") {
            changed |= insert_activation(
                &mut activation.features,
                (target.id.clone(), "default".to_owned()),
                &evidence,
            );
        }
    }
    changed
}

fn activate_nonoptional_dependencies(
    metadata: &Metadata,
    root: &Package,
    activation: &mut FeatureActivation,
) -> bool {
    let mut changed = false;
    let active_packages = activation.packages.keys().cloned().collect::<Vec<_>>();
    for package_id in active_packages {
        let Some(package) = metadata.packages.get(&package_id) else {
            continue;
        };
        for dep in package
            .dependencies
            .iter()
            .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0 && !dep.optional)
        {
            let evidence = dependency_edge_evidence(activation, root, package, dep);
            changed |= activate_dependency(
                metadata,
                activation,
                package,
                dependency_key(dep),
                &evidence,
            );
        }
    }
    changed
}

fn resolve_feature_activation(metadata: &Metadata, root: &Package) -> FeatureActivation {
    let mut activation = FeatureActivation::default();
    insert_activation(&mut activation.packages, root.id.clone(), &BTreeSet::new());
    if root.features.contains_key("default") {
        insert_activation(
            &mut activation.features,
            (root.id.clone(), "default".to_owned()),
            &BTreeSet::from(["default feature closure".to_owned()]),
        );
    }
    loop {
        let changed = activate_nonoptional_dependencies(metadata, root, &mut activation)
            | expand_active_features(metadata, &mut activation)
            | apply_active_dependencies(metadata, &mut activation);
        if !changed {
            break;
        }
    }
    activation
}

fn feature_test_double_hits(metadata: &Metadata, root: &Package) -> BTreeMap<String, String> {
    let activation = resolve_feature_activation(metadata, root);
    let mut hits = BTreeMap::new();
    for ((_, feature), evidence) in activation.features {
        if is_test_double_feature(&feature) {
            if let Some(evidence) = evidence.iter().next() {
                hits.entry(feature).or_insert_with(|| evidence.clone());
            }
        }
    }
    hits
}

fn production_source_lines(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("#[cfg(test)]") {
            break;
        }
        out.push((index.saturating_add(1), line));
    }
    out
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

fn crate_source_files<'a>(package: &Package, sources: &'a [SourceFile]) -> Vec<&'a SourceFile> {
    let Some(dir) = Path::new(&package.manifest_path).parent() else {
        return Vec::new();
    };
    let dir = canonical_or_original(dir);
    sources
        .iter()
        .filter(|source| source.path.starts_with(dir.join("src")))
        .collect()
}

fn is_production_scan_target(name: &str) -> bool {
    matches!(
        name,
        "pqvcs-kernel"
            | "pqvcs-keystore"
            | "pqvcs-sign"
            | "pqvcs-cli"
            | "pqvcs-server-core"
            | "pqvcs-server-error"
            | "pqvcs-server-qualification"
            | "pqvcs-server"
            | "pqvcs-client"
            | "pqvcs-witness"
            | "pqvcs-wire"
    )
}

fn check_test_doubles(metadata: &Metadata, sources: &[SourceFile]) -> Vec<Violation> {
    let mut out = Vec::new();
    for package in workspace_packages(metadata) {
        if !is_production_scan_target(&package.name) {
            continue;
        }

        for (feature, evidence) in feature_test_double_hits(metadata, package) {
            out.push(Violation::TestDoubleFeatureInRelease {
                package: package.name.clone(),
                feature,
                evidence,
            });
        }

        let crate_sources = crate_source_files(package, sources);
        for double in TEST_DOUBLES {
            let mut found = false;
            for source in &crate_sources {
                let lines = production_source_lines(&source.text);
                for (position, (line_number, line)) in lines.iter().enumerate() {
                    if line.trim_start().starts_with("//") || !line.contains(double) {
                        continue;
                    }
                    found = true;
                    if !has_nearby_test_gate(&lines, position) {
                        out.push(Violation::UngatedTestDouble {
                            package: package.name.clone(),
                            double,
                            path: source.path.clone(),
                            line: *line_number,
                        });
                    }
                }
            }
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
                            double: double.to_owned(),
                        });
                    }
                }
            }
        }
    }
    out
}

fn check_server_sim(metadata: &Metadata, sources: &[SourceFile]) -> Vec<Violation> {
    let mut out = Vec::new();
    let Some(sim) = workspace_package(metadata, "pqvcs-server-sim") else {
        return out;
    };
    for package in workspace_packages(metadata) {
        if package.name == "pqvcs-server-sim" {
            continue;
        }
        if reachable_normal_build(metadata, &package.id).contains(&sim.id) {
            out.push(Violation::ServerSimInProduction {
                dependent: package.name.clone(),
            });
        }
    }
    let has_release_refusal = crate_source_files(sim, sources).iter().any(|source| {
        source.text.contains("not(debug_assertions)") && source.text.contains("compile_error!")
    });
    if !has_release_refusal {
        out.push(Violation::MissingReleaseRefusal {
            package: sim.name.clone(),
            double: "pqvcs-server-sim".to_owned(),
        });
    }
    out
}

fn check_server_core(metadata: &Metadata, sources: &[SourceFile]) -> Vec<Violation> {
    let mut out = Vec::new();
    for crate_name in [
        "pqvcs-server-core",
        "pqvcs-server-error",
        "pqvcs-server-qualification",
        "pqvcs-wire",
    ] {
        let Some(core) = workspace_package(metadata, crate_name) else {
            continue;
        };
        for (name, _) in reachable_names(metadata, core) {
            if is_database_or_rpc(&name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::AuthoritativePath,
                    dependent: core.name.clone(),
                    dependency: name.clone(),
                    category: "database/HTTP3/gRPC",
                });
            } else if let Some(category) = forbidden_server_core_category(&name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::ServerCore,
                    dependent: core.name.clone(),
                    dependency: name,
                    category,
                });
            }
        }

        let mut roots = Vec::new();
        let core_dir = Path::new(&core.manifest_path)
            .parent()
            .map(canonical_or_original);
        if let Some(dir) = &core_dir {
            for name in ["lib.rs", "main.rs"] {
                let path = dir.join("src").join(name);
                if let Some(source) = sources.iter().find(|source| source.path == path) {
                    roots.push((path, source));
                }
            }
        }
        if roots.is_empty() {
            if let Some(dir) = &core_dir {
                out.push(Violation::ServerCoreUnsafe {
                    path: dir.join("src").join("lib.rs"),
                });
            }
        }
        for (path, source) in roots {
            let compact: String = source
                .text
                .chars()
                .filter(|ch| !ch.is_whitespace())
                .collect();
            if !compact.contains("#![forbid(unsafe_code)]") {
                out.push(Violation::ServerCoreUnsafe { path });
            }
        }
    }
    if let Some(server) = workspace_package(metadata, "pqvcs-server") {
        for (name, _) in reachable_names(metadata, server) {
            if is_database_or_rpc(&name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::AuthoritativePath,
                    dependent: server.name.clone(),
                    dependency: name,
                    category: "database/HTTP3/gRPC",
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{Node, NodeDep, PackageDep, KIND_DEV};

    fn package(id: String, name: &str, version: &str) -> Package {
        let registry = id.starts_with("registry+");
        Package {
            id,
            name: name.to_owned(),
            version: version.to_owned(),
            manifest_path: format!("/workspace/crates/{name}/Cargo.toml"),
            source: registry
                .then(|| "registry+https://github.com/rust-lang/crates.io-index".to_owned()),
            license: Some("Apache-2.0".to_owned()),
            dependencies: Vec::new(),
            features: BTreeMap::new(),
        }
    }

    fn workspace_package(name: &str) -> Package {
        package(
            format!("path+file:///workspace/crates/{name}#0.1.0"),
            name,
            "0.1.0",
        )
    }

    fn registry_package(name: &str, version: &str) -> Package {
        package(
            format!("registry+https://github.com/rust-lang/crates.io-index#{name}@{version}"),
            name,
            version,
        )
    }

    fn add_workspace(metadata: &mut Metadata, name: &str) -> String {
        let package = workspace_package(name);
        let id = package.id.clone();
        metadata.workspace_members.insert(id.clone());
        metadata.nodes.insert(
            id.clone(),
            Node {
                deps: Vec::new(),
                features: Vec::new(),
            },
        );
        metadata.packages.insert(id.clone(), package);
        id
    }

    fn add_registry(metadata: &mut Metadata, name: &str, version: &str) -> String {
        let package = registry_package(name, version);
        let id = package.id.clone();
        metadata.nodes.insert(
            id.clone(),
            Node {
                deps: Vec::new(),
                features: Vec::new(),
            },
        );
        metadata.packages.insert(id.clone(), package);
        id
    }

    fn fixture() -> Metadata {
        let mut metadata = Metadata {
            packages: BTreeMap::new(),
            workspace_members: BTreeSet::new(),
            nodes: BTreeMap::new(),
        };
        for name in TRUST_CRATES {
            add_workspace(&mut metadata, name);
        }
        for (name, version) in [("aws-lc-rs", "1.19.0"), ("aws-lc-sys", "0.47.0")] {
            add_registry(&mut metadata, name, version);
        }
        metadata
    }

    fn add_edge_named(metadata: &mut Metadata, from: &str, to: &str, kinds: u8, edge_name: &str) {
        let from_id = format!("path+file:///workspace/crates/{from}#0.1.0");
        if let Some(node) = metadata.nodes.get_mut(&from_id) {
            node.deps.push(NodeDep {
                name: edge_name.to_owned(),
                pkg: to.to_owned(),
                kinds,
            });
        }
    }

    fn add_edge(metadata: &mut Metadata, from: &str, to: &str, kinds: u8) {
        let edge_name = metadata
            .packages
            .get(to)
            .map(|package| package.name.replace('-', "_"))
            .unwrap_or_else(|| to.to_owned());
        add_edge_named(metadata, from, to, kinds, &edge_name);
    }

    fn workspace_dep(package: &str, features: &[&str]) -> PackageDep {
        PackageDep {
            package: package.to_owned(),
            rename: None,
            req: "*".to_owned(),
            source: None,
            kind: KIND_NORMAL,
            optional: false,
            uses_default_features: false,
            features: features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
        }
    }

    fn workspace_id(name: &str) -> String {
        format!("path+file:///workspace/crates/{name}#0.1.0")
    }

    fn analyze(metadata: &Metadata, sources: &[SourceFile]) -> Vec<Violation> {
        analyze_metadata(
            "[workspace]\n[workspace.dependencies]\npqvcs-kernel = { path = \"crates/pqvcs-kernel\" }\n",
            metadata,
            sources,
        )
        .violations
    }

    fn forbidden(
        rule: BoundaryRule,
        dependent: &str,
        dependency: &str,
        category: &'static str,
    ) -> Violation {
        Violation::ForbiddenDependency {
            rule,
            dependent: dependent.to_owned(),
            dependency: dependency.to_owned(),
            category,
        }
    }

    fn assert_has(violations: &[Violation], expected: Violation) {
        assert!(
            violations.contains(&expected),
            "{expected:?} not in {violations:?}"
        );
    }

    fn core_source(text: &str) -> SourceFile {
        SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-server-core/src/lib.rs"),
            text: text.to_owned(),
        }
    }

    #[test]
    fn at_c20_mutant_forbidden_dependency_in_every_trust_crate_is_typed() {
        for (dependency, category) in [
            ("tokio", "networking/async runtime"),
            ("serde", "general serialization"),
            ("rusqlite", "database"),
        ] {
            for trust in TRUST_CRATES {
                let mut metadata = fixture();
                let id = add_registry(&mut metadata, dependency, "1.0.0");
                add_edge(&mut metadata, trust, &id, KIND_NORMAL);
                assert_has(
                    &analyze(&metadata, &[]),
                    forbidden(BoundaryRule::TrustCrate, trust, dependency, category),
                );
            }
        }
    }

    #[test]
    fn at_c20_positive_trust_workspace_layering_is_exact() {
        let mut metadata = fixture();
        let kernel = workspace_id("pqvcs-kernel");
        let keystore = workspace_id("pqvcs-keystore");
        add_edge(&mut metadata, "pqvcs-sign", &keystore, KIND_NORMAL);
        add_edge(&mut metadata, "pqvcs-keystore", &kernel, KIND_NORMAL);
        let violations = analyze(&metadata, &[]);
        assert!(
            !violations.iter().any(|violation| matches!(
                violation,
                Violation::ForbiddenDependency {
                    rule: BoundaryRule::TrustCrate,
                    category: "workspace layering",
                    ..
                }
            )),
            "allowed on-ramp -> keystore -> kernel layering was refused: {violations:?}"
        );
    }

    #[test]
    fn at_c20_mutant_reversed_trust_workspace_layering_is_typed() {
        for (trust, dependency) in [
            ("pqvcs-kernel", "pqvcs-keystore"),
            ("pqvcs-kernel", "pqvcs-sign"),
            ("pqvcs-keystore", "pqvcs-sign"),
        ] {
            let mut metadata = fixture();
            let dependency_id = workspace_id(dependency);
            add_edge(&mut metadata, trust, &dependency_id, KIND_NORMAL);
            assert_has(
                &analyze(&metadata, &[]),
                forbidden(
                    BoundaryRule::TrustCrate,
                    trust,
                    dependency,
                    "workspace layering",
                ),
            );
        }
    }

    #[test]
    fn at_c20_mutant_transitive_workspace_layering_is_typed() {
        let mut metadata = fixture();
        let helper = add_workspace(&mut metadata, "pqvcs-helper");
        let sign = workspace_id("pqvcs-sign");
        add_edge(&mut metadata, "pqvcs-kernel", &helper, KIND_NORMAL);
        add_edge(&mut metadata, "pqvcs-helper", &sign, KIND_NORMAL);
        let violations = analyze(&metadata, &[]);
        for dependency in ["pqvcs-helper", "pqvcs-sign"] {
            assert_has(
                &violations,
                forbidden(
                    BoundaryRule::TrustCrate,
                    "pqvcs-kernel",
                    dependency,
                    "workspace layering",
                ),
            );
        }
    }

    #[test]
    fn at_c20_dev_only_workspace_layering_edge_is_not_release_evidence() {
        let mut metadata = fixture();
        let sign = workspace_id("pqvcs-sign");
        add_edge(&mut metadata, "pqvcs-kernel", &sign, KIND_DEV);
        let violations = analyze(&metadata, &[]);
        assert!(
            !violations.iter().any(|violation| matches!(
                violation,
                Violation::ForbiddenDependency {
                    rule: BoundaryRule::TrustCrate,
                    category: "workspace layering",
                    ..
                }
            )),
            "dev-only edge must not count as release evidence: {violations:?}"
        );
    }

    #[test]
    fn at_c20_mutant_secondary_crypto_is_typed() {
        for dependency in [
            "sha2",
            "pqcrypto-dilithium",
            "libcrux-ml-dsa",
            "aes",
            "sha1",
            "oqs",
            "hmac",
        ] {
            let mut metadata = fixture();
            let id = add_registry(&mut metadata, dependency, "1.0.0");
            add_edge(&mut metadata, "pqvcs-kernel", &id, KIND_NORMAL);
            assert_has(
                &analyze(&metadata, &[]),
                Violation::SecondaryCrypto {
                    dependent: "pqvcs-kernel".to_owned(),
                    dependency: dependency.to_owned(),
                },
            );
        }
    }

    #[test]
    fn at_c20_chacha20_is_scoped_to_the_benchmark_rng_exception() {
        for (root, expect_violation) in [("pqvcs-kernel", true), ("pqvcs-bench", false)] {
            let mut metadata = fixture();
            if root == "pqvcs-bench" {
                add_workspace(&mut metadata, root);
            }
            let id = add_registry(&mut metadata, "chacha20", "0.10.2");
            add_edge(&mut metadata, root, &id, KIND_NORMAL);
            let violations = analyze(&metadata, &[]);
            assert_eq!(
                violations.iter().any(|violation| matches!(
                    violation,
                    Violation::SecondaryCrypto { dependent, dependency }
                        if dependent == root && dependency == "chacha20"
                )),
                expect_violation
            );
        }
    }

    #[test]
    fn at_c20_mutant_nonexact_pins_have_exact_type_and_position() {
        let metadata = fixture();
        let violations = analyze_metadata(
            "[workspace]\n[workspace.dependencies]\nhex = \"0.4.3\"\n",
            &metadata,
            &[],
        )
        .violations;
        assert_eq!(
            violations,
            vec![Violation::NonExactWorkspacePin {
                dependency: "hex".to_owned(),
                requirement: "0.4.3".to_owned(),
                line: 3,
            }]
        );

        let mut metadata = fixture();
        let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
        if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
            kernel.dependencies.push(PackageDep {
                package: "hex".to_owned(),
                rename: None,
                req: "^0.4.3".to_owned(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
                kind: KIND_NORMAL,
                optional: false,
                uses_default_features: true,
                features: Vec::new(),
            });
        }
        assert_has(
            &analyze(&metadata, &[]),
            Violation::NonExactDependencyPin {
                package: "pqvcs-kernel".to_owned(),
                dependency: "hex".to_owned(),
                requirement: "^0.4.3".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_aws_lc_mismatch_or_duplicate_is_typed() {
        for (package, expected) in [("aws-lc-rs", "1.19.0"), ("aws-lc-sys", "0.47.0")] {
            let mut metadata = fixture();
            for resolved in metadata.packages.values_mut() {
                if resolved.name == package {
                    resolved.version = "0.0.0".to_owned();
                }
            }
            assert_has(
                &analyze(&metadata, &[]),
                Violation::CryptoProviderVersion {
                    package,
                    expected,
                    actual: "0.0.0".to_owned(),
                },
            );
        }

        let mut metadata = fixture();
        add_registry(&mut metadata, "aws-lc-rs", "1.18.0");
        assert_has(
            &analyze(&metadata, &[]),
            Violation::DuplicateCryptoProvider {
                package: "aws-lc-rs",
                versions: vec!["1.18.0".to_owned(), "1.19.0".to_owned()],
            },
        );
    }

    #[test]
    fn at_c20_mutant_test_signer_release_activation_is_typed() {
        let mut metadata = fixture();
        let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
        if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
            kernel.features.insert(
                "default".to_owned(),
                vec!["mldsa-context".to_owned(), "test-utils".to_owned()],
            );
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        assert_has(
            &analyze(&metadata, &[]),
            Violation::TestDoubleFeatureInRelease {
                package: "pqvcs-kernel".to_owned(),
                feature: "test-utils".to_owned(),
                evidence: "default feature closure".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_transitive_dependency_feature_reaches_test_signer() {
        let mut metadata = fixture();
        let kernel_id = workspace_id("pqvcs-kernel");
        if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
            kernel
                .features
                .insert("interop".to_owned(), vec!["test-utils".to_owned()]);
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        let sign_id = workspace_id("pqvcs-sign");
        if let Some(sign) = metadata.packages.get_mut(&sign_id) {
            sign.dependencies
                .push(workspace_dep("pqvcs-kernel", &["interop"]));
        }
        add_edge(&mut metadata, "pqvcs-sign", &kernel_id, KIND_NORMAL);
        assert_has(
            &analyze(&metadata, &[]),
            Violation::TestDoubleFeatureInRelease {
                package: "pqvcs-sign".to_owned(),
                feature: "test-utils".to_owned(),
                evidence: "normal/build dependency pqvcs-kernel".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_renamed_weak_feature_path_reaches_test_signer() {
        let mut metadata = fixture();
        let kernel_id = workspace_id("pqvcs-kernel");
        if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
            kernel
                .features
                .insert("interop".to_owned(), vec!["test-utils".to_owned()]);
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        let sign_id = workspace_id("pqvcs-sign");
        if let Some(sign) = metadata.packages.get_mut(&sign_id) {
            let mut dependency = workspace_dep("pqvcs-kernel", &[]);
            dependency.rename = Some("kernel-alias".to_owned());
            sign.dependencies.push(dependency);
            sign.features.insert(
                "default".to_owned(),
                vec!["kernel-alias?/interop".to_owned()],
            );
        }
        add_edge_named(
            &mut metadata,
            "pqvcs-sign",
            &kernel_id,
            KIND_NORMAL,
            "kernel_alias",
        );
        assert_has(
            &analyze(&metadata, &[]),
            Violation::TestDoubleFeatureInRelease {
                package: "pqvcs-sign".to_owned(),
                feature: "test-utils".to_owned(),
                evidence: "default feature closure".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_test_signer_source_is_typed_and_inputs_are_unchanged() {
        let metadata = fixture();
        let source = SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/root.rs"),
            text: "pub struct TestRootSigner;\n".to_owned(),
        };
        assert_has(
            &analyze(&metadata, std::slice::from_ref(&source)),
            Violation::UngatedTestDouble {
                package: "pqvcs-kernel".to_owned(),
                double: "TestRootSigner",
                path: source.path.clone(),
                line: 1,
            },
        );
        assert_eq!(source.text, "pub struct TestRootSigner;\n");
    }

    #[test]
    fn at_c20_missing_compile_time_release_refusal_is_typed() {
        let mut metadata = fixture();
        let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
        if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        let source = SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/root.rs"),
            text: "#[cfg(all(debug_assertions, any(test, feature = \"test-utils\")))]\npub struct TestRootSigner;\n".to_owned(),
        };
        assert_has(
            &analyze(&metadata, std::slice::from_ref(&source)),
            Violation::MissingReleaseRefusal {
                package: "pqvcs-kernel".to_owned(),
                double: "TestRootSigner".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_server_sim_release_path_is_typed_but_dev_edges_are_allowed() {
        for (kind, expect_violation) in [(KIND_NORMAL, true), (KIND_DEV, false)] {
            let mut metadata = fixture();
            let sim_id = add_workspace(&mut metadata, "pqvcs-server-sim");
            add_edge(&mut metadata, "pqvcs-sign", &sim_id, kind);
            let violations = analyze(&metadata, &[]);
            assert_eq!(
                violations
                    .iter()
                    .any(|v| matches!(v, Violation::ServerSimInProduction { .. })),
                expect_violation
            );
            if expect_violation {
                assert_has(
                    &violations,
                    Violation::ServerSimInProduction {
                        dependent: "pqvcs-sign".to_owned(),
                    },
                );
                assert_has(
                    &violations,
                    Violation::MissingReleaseRefusal {
                        package: "pqvcs-server-sim".to_owned(),
                        double: "pqvcs-server-sim".to_owned(),
                    },
                );
            }
        }
    }

    #[test]
    fn at_c20_forward_server_core_boundary_mutants_are_typed() {
        let safe = core_source("#![forbid(unsafe_code)]\n");
        for (dependency, expected) in [
            (
                "tokio",
                forbidden(
                    BoundaryRule::ServerCore,
                    "pqvcs-server-core",
                    "tokio",
                    "Tokio/async runtime",
                ),
            ),
            (
                "rusqlite",
                forbidden(
                    BoundaryRule::AuthoritativePath,
                    "pqvcs-server-core",
                    "rusqlite",
                    "database/HTTP3/gRPC",
                ),
            ),
        ] {
            let mut metadata = fixture();
            add_workspace(&mut metadata, "pqvcs-server-core");
            let id = add_registry(&mut metadata, dependency, "1.0.0");
            add_edge(&mut metadata, "pqvcs-server-core", &id, KIND_NORMAL);
            assert_has(&analyze(&metadata, std::slice::from_ref(&safe)), expected);
        }

        let mut metadata = fixture();
        add_workspace(&mut metadata, "pqvcs-server-core");
        let unsafe_root = core_source("pub fn core() {}\n");
        assert_has(
            &analyze(&metadata, std::slice::from_ref(&unsafe_root)),
            Violation::ServerCoreUnsafe {
                path: unsafe_root.path.clone(),
            },
        );

        for crate_name in [
            "pqvcs-server-error",
            "pqvcs-server-qualification",
            "pqvcs-wire",
        ] {
            let safe_root = SourceFile {
                path: PathBuf::from(format!("/workspace/crates/{crate_name}/src/lib.rs")),
                text: "#![forbid(unsafe_code)]\n".to_owned(),
            };
            let mut metadata = fixture();
            add_workspace(&mut metadata, crate_name);
            let tokio_id = add_registry(&mut metadata, "tokio", "1.0.0");
            add_edge(&mut metadata, crate_name, &tokio_id, KIND_NORMAL);
            assert_has(
                &analyze(&metadata, std::slice::from_ref(&safe_root)),
                forbidden(
                    BoundaryRule::ServerCore,
                    crate_name,
                    "tokio",
                    "Tokio/async runtime",
                ),
            );

            let mut metadata = fixture();
            add_workspace(&mut metadata, crate_name);
            let unsafe_root = SourceFile {
                path: PathBuf::from(format!("/workspace/crates/{crate_name}/src/lib.rs")),
                text: "pub fn helper() {}\n".to_owned(),
            };
            assert_has(
                &analyze(&metadata, std::slice::from_ref(&unsafe_root)),
                Violation::ServerCoreUnsafe {
                    path: unsafe_root.path.clone(),
                },
            );
        }
    }
}
