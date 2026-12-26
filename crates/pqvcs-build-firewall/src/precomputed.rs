//! Precomputed Cargo build-graph bundle for offline CI test shards.
//!
//! Build jobs (`linux_build`, `windows_build`) generate a compact JSON bundle
//! while their Cargo registry cache is warm. Test shards opt in by setting
//! [`PRECOMPUTED_GRAPH_ENV`] to the bundle path. Loading always fails closed
//! if the file is missing, unreadable, symlinked, malformed, or bound to a
//! different `Cargo.lock` SHA-256 digest.

use std::collections::BTreeMap;
use std::path::Path;

use crate::json::{self, JsonValue};
use crate::metadata::Metadata;
use crate::policy::is_sha256_hex;
use crate::regular_file;
use crate::FirewallError;

/// Opt-in environment variable pointing to a precomputed build-graph JSON bundle.
pub const PRECOMPUTED_GRAPH_ENV: &str = "PQVCS_FIREWALL_PRECOMPUTED_GRAPH";

/// Supported schema version for precomputed build-graph bundles.
pub(crate) const PRECOMPUTED_GRAPH_SCHEMA_VERSION: &str = "1";

/// Maximum allowed size of a precomputed graph bundle (32 MiB).
const MAX_PRECOMPUTED_GRAPH_BYTES: u64 = 32 * 1024 * 1024;

/// A validated, `Cargo.lock`-bound precomputed Cargo graph bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrecomputedGraph {
    cargo_lock_sha256: String,
    workspace_root: String,
    metadata_json: String,
    tree_features: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

impl PrecomputedGraph {
    /// Loads and validates a precomputed graph bundle against `workspace_root/Cargo.lock`.
    ///
    /// Fails closed if the bundle or `Cargo.lock` cannot be read, if the JSON
    /// schema is invalid, or if the recorded `Cargo.lock` SHA-256 digest does
    /// not match the workspace's `Cargo.lock`.
    pub fn load_for_workspace(path: &Path, workspace_root: &Path) -> Result<Self, FirewallError> {
        let lock_path = workspace_root.join("Cargo.lock");
        let lock_bytes =
            regular_file::read_bytes_bounded(&lock_path, regular_file::MAX_MANIFEST_BYTES)
                .map_err(|source| FirewallError::Io {
                    path: lock_path.display().to_string(),
                    source,
                })?;
        Self::load_with_lock_bytes(path, &lock_bytes)
    }

    /// Loads and validates a precomputed graph bundle against raw `Cargo.lock` bytes.
    pub(crate) fn load_with_lock_bytes(
        path: &Path,
        cargo_lock_bytes: &[u8],
    ) -> Result<Self, FirewallError> {
        if path.as_os_str().is_empty() {
            return Err(FirewallError::PrecomputedGraph {
                path: String::new(),
                detail: format!("{PRECOMPUTED_GRAPH_ENV} is set to an empty path"),
            });
        }
        let path_display = path.display().to_string();
        let raw = regular_file::read_to_string_bounded(path, MAX_PRECOMPUTED_GRAPH_BYTES).map_err(
            |source| FirewallError::PrecomputedGraph {
                path: path_display.clone(),
                detail: format!("failed to read bundle: {source}"),
            },
        )?;
        let expected_sha256 = sha256_hex(cargo_lock_bytes);
        Self::parse_and_verify(&path_display, &raw, &expected_sha256)
    }

    #[doc(hidden)]
    pub fn parse_and_verify(
        path_display: &str,
        raw: &str,
        expected_lock_sha256: &str,
    ) -> Result<Self, FirewallError> {
        let root = json::parse(raw).map_err(|error| FirewallError::PrecomputedGraph {
            path: path_display.to_owned(),
            detail: format!("invalid JSON: {error}"),
        })?;
        if root.as_object().is_none() {
            return Err(bundle_err(path_display, "root value must be a JSON object"));
        }

        let schema_version = required_str(&root, "schema_version", path_display)?;
        if schema_version != PRECOMPUTED_GRAPH_SCHEMA_VERSION {
            return Err(bundle_err(
                path_display,
                &format!(
                    "unsupported schema_version '{schema_version}' (expected '{PRECOMPUTED_GRAPH_SCHEMA_VERSION}')"
                ),
            ));
        }

        let cargo_lock_sha256 = required_str(&root, "cargo_lock_sha256", path_display)?;
        if !is_sha256_hex(cargo_lock_sha256) {
            return Err(bundle_err(
                path_display,
                "cargo_lock_sha256 is not a valid 64-character lowercase hex SHA-256 digest",
            ));
        }
        if cargo_lock_sha256 != expected_lock_sha256 {
            return Err(bundle_err(
                path_display,
                &format!(
                    "Cargo.lock SHA-256 mismatch: bundle has {cargo_lock_sha256}, workspace has {expected_lock_sha256}"
                ),
            ));
        }

        let workspace_root = required_str(&root, "workspace_root", path_display)?;
        if workspace_root.is_empty() {
            return Err(bundle_err(path_display, "workspace_root must not be empty"));
        }

        let metadata_json = required_str(&root, "metadata_json", path_display)?;
        if metadata_json.is_empty() {
            return Err(bundle_err(path_display, "metadata_json must not be empty"));
        }

        let tree_features = parse_tree_features(&root, path_display)?;

        Ok(Self {
            cargo_lock_sha256: cargo_lock_sha256.to_owned(),
            workspace_root: workspace_root.to_owned(),
            metadata_json: metadata_json.to_owned(),
            tree_features,
        })
    }

    /// Returns the verified lowercase hexadecimal `Cargo.lock` SHA-256 digest.
    pub fn cargo_lock_sha256(&self) -> &str {
        &self.cargo_lock_sha256
    }

    /// Returns the recorded `workspace_root` path from the build environment.
    pub(crate) fn workspace_root(&self) -> &str {
        &self.workspace_root
    }

    /// Returns the raw `cargo metadata --format-version 1 --locked --all-features --offline` JSON.
    pub fn metadata_json(&self) -> &str {
        &self.metadata_json
    }

    /// Looks up the precomputed sorted, deduplicated `cargo tree` feature lines
    /// for `(scope, package)`.
    ///
    /// Fails closed if either `scope` or `package` is absent from the bundle.
    pub fn tree_features(&self, scope: &str, package: &str) -> Result<Vec<String>, FirewallError> {
        let scope_map =
            self.tree_features
                .get(scope)
                .ok_or_else(|| FirewallError::PrecomputedGraph {
                    path: PRECOMPUTED_GRAPH_ENV.to_owned(),
                    detail: format!("precomputed tree_features is missing scope '{scope}'"),
                })?;
        scope_map
            .get(package)
            .cloned()
            .ok_or_else(|| FirewallError::PrecomputedGraph {
                path: PRECOMPUTED_GRAPH_ENV.to_owned(),
                detail: format!(
                    "precomputed tree_features scope '{scope}' is missing package '{package}'"
                ),
            })
    }
}

/// Evaluates `root` using an explicit `Cargo.lock`-bound precomputed graph bundle.
///
/// Fails closed if the bundle is missing, unreadable, malformed, or bound to a
/// different `Cargo.lock` SHA-256 digest.
pub fn check_workspace_with_precomputed_graph(
    root: &Path,
    bundle_path: &Path,
) -> Result<crate::AnalysisReport, FirewallError> {
    crate::firewall::check_workspace_with_options(root, true, Some(bundle_path), None)
}

/// Evaluates `root` using a precomputed `cargo metadata` JSON file.
///
/// Reads `metadata_path` with bounded regular-file checks (refusing symlinks,
/// non-regular files, and oversized inputs) and cross-verifies it against
/// `Cargo.lock`, `supply-chain/approved-graph.toml`, and `deny.toml`.
pub fn check_workspace_with_metadata_path(
    root: &Path,
    metadata_path: &Path,
) -> Result<crate::AnalysisReport, FirewallError> {
    crate::firewall::check_workspace_with_options(root, false, None, Some(metadata_path))
}

pub(crate) fn load_metadata_for_lock(
    bundle_path: &Path,
    cargo_lock_bytes: &[u8],
) -> Result<(String, Option<String>), FirewallError> {
    let bundle = PrecomputedGraph::load_with_lock_bytes(bundle_path, cargo_lock_bytes)?;
    Ok((
        bundle.metadata_json().to_owned(),
        Some(bundle.workspace_root().to_owned()),
    ))
}

/// Remaps workspace member `manifest_path` entries from `from_root` to `to_root`
/// so source scanning inspects the local checkout even when build and shard
/// runners use different workspace paths.
#[doc(hidden)]
pub fn remap_workspace_manifests(
    metadata: &mut Metadata,
    from_root: &str,
    to_root: &Path,
) -> Result<(), FirewallError> {
    let from_path = Path::new(from_root);
    for id in &metadata.workspace_members {
        if let Some(package) = metadata.packages.get_mut(id) {
            let manifest = Path::new(&package.manifest_path);
            let rel = manifest.strip_prefix(from_path).map_err(|_| {
                FirewallError::PrecomputedGraph {
                    path: PRECOMPUTED_GRAPH_ENV.to_owned(),
                    detail: format!(
                        "workspace package '{}' manifest_path '{}' is outside recorded workspace_root '{}'",
                        package.name, package.manifest_path, from_root
                    ),
                }
            })?;
            package.manifest_path = to_root.join(rel).to_string_lossy().into_owned();
        }
    }
    Ok(())
}

fn bundle_err(path: &str, detail: &str) -> FirewallError {
    FirewallError::PrecomputedGraph {
        path: path.to_owned(),
        detail: detail.to_owned(),
    }
}

fn required_str<'a>(
    object: &'a JsonValue,
    key: &str,
    path_display: &str,
) -> Result<&'a str, FirewallError> {
    object
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| bundle_err(path_display, &format!("field '{key}' must be a string")))
}

fn parse_tree_features(
    root: &JsonValue,
    path_display: &str,
) -> Result<BTreeMap<String, BTreeMap<String, Vec<String>>>, FirewallError> {
    let scopes_obj = root
        .get("tree_features")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| bundle_err(path_display, "field 'tree_features' must be a JSON object"))?;
    let mut out = BTreeMap::new();
    for (scope_name, scope_val) in scopes_obj {
        let packages_obj = scope_val.as_object().ok_or_else(|| {
            bundle_err(
                path_display,
                &format!("tree_features.{scope_name} must be a JSON object"),
            )
        })?;
        let mut packages = BTreeMap::new();
        for (pkg_name, features_val) in packages_obj {
            let items = features_val.as_array().ok_or_else(|| {
                bundle_err(
                    path_display,
                    &format!("tree_features.{scope_name}.{pkg_name} must be an array of strings"),
                )
            })?;
            let mut features = Vec::with_capacity(items.len());
            for item in items {
                let text = item.as_str().ok_or_else(|| {
                    bundle_err(
                        path_display,
                        &format!("tree_features.{scope_name}.{pkg_name} must contain only strings"),
                    )
                })?;
                features.push(text.to_owned());
            }
            packages.insert(pkg_name.clone(), features);
        }
        out.insert(scope_name.clone(), packages);
    }
    Ok(out)
}

#[doc(hidden)]
pub fn sha256_hex(bytes: &[u8]) -> String {
    #[cfg(feature = "provenance")]
    let digest = {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
        let mut out = [0_u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    };
    #[cfg(not(feature = "provenance"))]
    let digest = sha256_pure(bytes);

    encode_hex(&digest)
}

#[doc(hidden)]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

/// Self-contained FIPS 180-4 SHA-256 used only when `--no-default-features`
/// disables `aws-lc-rs`.
#[cfg(any(not(feature = "provenance"), debug_assertions))]
#[doc(hidden)]
pub fn sha256_pure(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let mut padded = Vec::with_capacity(data.len().saturating_add(72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len().wrapping_rem(64) != 56 {
        padded.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 64];
        for (slot, word) in w.iter_mut().take(16).zip(block.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word);
        }
        for i in 16_usize..64 {
            let w15 = w.get(i.wrapping_sub(15)).copied().unwrap_or(0);
            let w2 = w.get(i.wrapping_sub(2)).copied().unwrap_or(0);
            let w16 = w.get(i.wrapping_sub(16)).copied().unwrap_or(0);
            let w7 = w.get(i.wrapping_sub(7)).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (ki, wi) in K.iter().copied().zip(w.iter().copied()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let deltas = [a, b, c, d, e, f, g, h];
        for (slot, delta) in state.iter_mut().zip(deltas.iter().copied()) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut out = [0_u8; 32];
    for (chunk, word) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(state.iter().copied())
    {
        *chunk = word.to_be_bytes();
    }
    out
}
