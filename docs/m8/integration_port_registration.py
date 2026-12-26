#!/usr/bin/env python3
"""Validation helpers for the M8-0.3 integration-port registration map.

The validator is fail-closed: changed integrator-owned files, dependency rows,
feature/license pins, graph proofs or port registrations raise
RegistrationError before the map can be accepted. It is a consistency oracle
for the checked-in baseline; it is not production or external-lane evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

from docs.m8.manifest_common import bind_manifest_helpers, sha384_bytes

MANIFEST_REL = Path("docs/m8/integration-port-registration-map.json")
PIN_DIGEST_RE = re.compile(r"^sha384:[0-9a-f]{96}$")

EXPECTED_PORT_IDS = {
    "storage-fs-floor",
    "hosted-archive-store",
    "hosted-state-store",
    "hosted-transport-operator",
    "service-clock-terms-source",
    "recovery-store-operations-sink",
}

EXPECTED_PORT_OWNERS = {
    "storage-fs-floor": ["M8-1.4"],
    "hosted-archive-store": ["M8-1.4"],
    "hosted-state-store": ["M8-1.4"],
    "hosted-transport-operator": ["M8-1.3"],
    "service-clock-terms-source": ["M8-1.5"],
    "recovery-store-operations-sink": ["M8-1.7", "M8-1.8"],
}

EXPECTED_PORT_CONTRACTS = {
    "storage-fs-floor": "StorageFs + FloorStorageFs",
    "hosted-archive-store": "HostedArchiveStore",
    "hosted-state-store": "HostedStateStore",
    "hosted-transport-operator": "HostedTransport / OperatorTransport",
    "service-clock-terms-source": "ServiceClock / TermsSource",
    "recovery-store-operations-sink": "RecoveryStore / OperationsSink",
}

PORT_SOURCE_REQUIREMENTS = {
    "storage-fs-floor": {
        "definitionPins": {
            "crates/pqvcs-server-foundation/src/storage.rs": [
                "pub trait StorageFs",
                "pub trait FloorStorageFs",
            ],
        },
        "implementationPins": {
            "crates/pqvcs-hosted-store/src/lib.rs": [
                "impl SeamAdapter for PgHostedStore",
                "impl StorageFs for PgHostedStore",
                "impl FloorStorageFs for PgHostedStore",
            ],
        },
        "absentSymbols": {},
    },
    "hosted-archive-store": {
        "definitionPins": {
            "crates/pqvcs-server-foundation/src/storage.rs": ["pub trait HostedArchiveStore"],
        },
        "implementationPins": {
            "crates/pqvcs-hosted-store/src/lib.rs": ["impl HostedArchiveStore for PgHostedStore"],
        },
        "absentSymbols": {},
    },
    "hosted-state-store": {
        "definitionPins": {
            "crates/pqvcs-hosted-store/src/lib.rs": ["pub trait HostedStateStore"],
        },
        "implementationPins": {
            "crates/pqvcs-hosted-store/src/lib.rs": ["impl HostedStateStore for PgHostedStore"],
        },
        "absentSymbols": {},
    },
    "hosted-transport-operator": {
        "definitionPins": {
            "crates/pqvcs-hosted-net/src/lib.rs": [
                "pub trait HostedTransport",
                "pub trait OperatorTransport",
            ],
        },
        "implementationPins": {
            "crates/pqvcs-hosted-net/src/lib.rs": [
                "impl HostedTransport for AuthenticatedClient",
                "impl OperatorTransport for OperatorClient",
            ],
        },
        "absentSymbols": {},
    },
    "service-clock-terms-source": {
        "definitionPins": {},
        "implementationPins": {},
        "absentSymbols": {
            "crates/pqvcs-server-foundation/src/seams.rs": ["pub trait ServiceClock"],
            "crates/pqvcs-server-ops/src/hosted_terms.rs": ["pub trait TermsSource"],
        },
    },
    "recovery-store-operations-sink": {
        "definitionPins": {
            "crates/pqvcs-hosted-store/src/recovery.rs": ["pub trait RecoveryStore"],
            "crates/pqvcs-server-ops/src/hosted_operations.rs": ["pub trait OperationsSink"],
        },
        "implementationPins": {
            "crates/pqvcs-hosted-store/src/recovery.rs": ["impl RecoveryStore for PgHostedStore"],
        },
        "absentSymbols": {},
    },
}

PRODUCTION_GRAPH_ROOTS = [
    "pqvcs-cli-core",
    "pqvcs-cli",
    "pqvcs-hosted-client",
    "pqvcs-hosted-net",
    "pqvcs-hosted-store",
    "pqvcs-hosted-service",
    "pqvcs-server-error",
    "pqvcs-server-qualification",
    "pqvcs-kernel",
    "pqvcs-keystore",
    "pqvcs-sign",
]

DEFAULT_VERIFIER_FORBIDDEN = [
    "pqvcs-hosted-net",
    "pqvcs-hosted-store",
    "pqvcs-hosted-service",
    "postgres",
    "postgres-native-tls",
    "native-tls",
    "tokio",
    "tokio-postgres",
    "postgres-protocol",
    "postgres-types",
    "tokio-native-tls",
    "openssl",
    "openssl-sys",
    "sha2",
    "md-5",
    "hmac",
]

EXPECTED_CRYPTO_PROVIDERS = {
    "aws-lc-rs": {
        "version": "1.19.0",
        "defaultFeatures": False,
        "requestedFeatures": ["alloc", "aws-lc-sys", "prebuilt-nasm"],
    },
    "aws-lc-sys": {
        "version": "0.47.0",
        "defaultFeatures": False,
        "requestedFeatures": ["prebuilt-nasm"],
    },
}

EXPECTED_TRANSPORT_DEPENDENCIES = {
    "aws-lc-rs": {
        "version": "1.19.0",
        "defaultFeatures": False,
        "requestedFeatures": ["alloc", "aws-lc-sys", "prebuilt-nasm"],
    },
    "zeroize": {
        "version": "1.9.2",
        "defaultFeatures": True,
        "requestedFeatures": [],
    },
}

EXPECTED_STORAGE_DEPENDENCIES = {
    "aws-lc-rs": {
        "version": "1.19.0",
        "defaultFeatures": False,
        "requestedFeatures": ["alloc", "aws-lc-sys", "prebuilt-nasm"],
    },
    "native-tls": {
        "version": "0.2.18",
        "defaultFeatures": True,
        "requestedFeatures": [],
    },
    "postgres": {
        "version": "0.19.15",
        "defaultFeatures": True,
        "requestedFeatures": [],
    },
    "postgres-native-tls": {
        "version": "0.5.3",
        "defaultFeatures": True,
        "requestedFeatures": [],
    },
}

EXPECTED_CRITICAL_TRANSITIVE_STORAGE = {
    "hmac": "0.13.0",
    "md-5": "0.11.0",
    "openssl": "0.10.82",
    "openssl-sys": "0.9.118",
    "postgres-protocol": "0.6.13",
    "postgres-types": "0.2.15",
    "sha2": "0.11.3",
    "tokio": "1.54.2",
    "tokio-native-tls": "0.3.1",
    "tokio-postgres": "0.7.19",
}

EXPECTED_SECONDARY_CRYPTO_WRAPPERS = {
    "sha2": ["postgres-protocol"],
    "md-5": ["postgres-protocol"],
    "hmac": ["postgres-protocol"],
    "openssl": ["native-tls"],
    "openssl-sys": ["native-tls", "openssl"],
}

EXPECTED_VERIFICATION = {
    "BUILD": [
        "cargo build --locked -p pqvcs-hosted-service",
        "cargo build --locked -p pqvcs-hosted-client --target-dir target/m8-client",
        "cargo build --locked -p pqvcs-cli",
    ],
    "FIREWALL": [
        "cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .",
        "cargo deny --locked --all-features check",
        "cargo build --locked -p pqvcs-cli --no-default-features --target-dir target/m8-interim",
    ],
    "GUARDS": [
        "python scripts/check-action-pins.py",
        "python -m unittest discover -s scripts/automation",
        'git log -1 --format="%H %ae"',
    ],
    "registration": ["python -m unittest docs/m8/test_integration_port_registration.py"],
    "firewallMutationTests": ["cargo test --locked -p pqvcs-build-firewall"],
    "additional": [
        "cargo fmt --all -- --check",
        "git diff --check",
    ],
}


class RegistrationError(ValueError):
    """Raised when the registration map or a checked invariant is invalid."""


_MANIFEST_HELPERS = bind_manifest_helpers(
    manifest_rel=MANIFEST_REL,
    error_cls=RegistrationError,
    path_label="path",
)
fail = _MANIFEST_HELPERS["fail"]
require = _MANIFEST_HELPERS["require"]
load_json = _MANIFEST_HELPERS["load_json"]
load_manifest = _MANIFEST_HELPERS["load_manifest"]
_validate_relative_path = _MANIFEST_HELPERS["_validate_relative_path"]


def expect_equal(actual, expected, context: str) -> None:
    require(actual == expected, f"{context}: expected {expected!r}, got {actual!r}")


def load_toml(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"missing TOML input: {path}")
    except tomllib.TOMLDecodeError as exc:
        fail(f"invalid TOML input {path}: {exc}")


def validate_file_pin(root: Path, pin: dict, context: str) -> None:
    require(isinstance(pin, dict), f"{context}: file pin must be an object")
    for key in ("path", "bytes", "sha384"):
        require(key in pin, f"{context}: missing key {key}")
    path = _validate_relative_path(pin["path"], context)
    require(isinstance(pin["bytes"], int) and pin["bytes"] >= 0, f"{context}: invalid byte length")
    require(
        isinstance(pin["sha384"], str) and PIN_DIGEST_RE.fullmatch(pin["sha384"]),
        f"{context}: invalid SHA-384 pin syntax",
    )
    target = root / path
    if not target.is_file():
        fail(f"missing pin target: {path} ({context})")
    data = target.read_bytes()
    if len(data) != pin["bytes"]:
        fail(f"changed pin byte length: {path} expected {pin['bytes']} got {len(data)}")
    if pin["sha384"] != "sha384:" + sha384_bytes(data):
        fail(f"changed pin digest: {path}")


def _validate_header_and_boundary(manifest: dict) -> None:
    expect_equal(manifest.get("schema"), "pqvcs/m8-integration-port-registration-map/v1", "schema")
    expect_equal(manifest.get("task"), "M8-0.3", "task")
    expect_equal(manifest.get("scrum"), "SCRUM-289", "scrum")
    expect_equal(manifest.get("acceptanceCriteria"), ["AC-02", "AC-03", "AC-14"], "acceptanceCriteria")
    expect_equal(manifest.get("base", {}).get("m8SpecRevision"), "89d385f32606b03ce4b89ead1271b305632a2ffb", "base.m8SpecRevision")
    require("not production qualification" in manifest.get("status", ""), "status must deny production qualification")
    require("not a freeze" in manifest.get("status", ""), "status must deny a freeze")

    boundary = manifest.get("boundary")
    require(isinstance(boundary, dict), "boundary must be an object")
    expect_equal(boundary.get("syntheticOnly"), True, "boundary.syntheticOnly")
    expect_equal(boundary.get("externalTenantData"), False, "boundary.externalTenantData")
    expect_equal(boundary.get("externalServiceDependency"), False, "boundary.externalServiceDependency")
    expect_equal(boundary.get("g1ExternalApproval"), "closed; not claimed", "boundary.g1ExternalApproval")
    expect_equal(boundary.get("g2ApprovalClaimed"), False, "boundary.g2ApprovalClaimed")
    expect_equal(boundary.get("formatFreeze"), False, "boundary.formatFreeze")
    expect_equal(boundary.get("productionQualification"), False, "boundary.productionQualification")
    expect_equal(boundary.get("publicRelease"), False, "boundary.publicRelease")
    require("not inside this artifact" in boundary.get("selfReference", ""), "self-reference boundary missing")

    meaning = manifest.get("portMeaning")
    require(isinstance(meaning, dict), "portMeaning must be an object")
    expect_equal(meaning.get("kind"), "hexagonal adapter contracts", "portMeaning.kind")
    expect_equal(meaning.get("networkSocketNumbers"), "not reserved by this artifact", "portMeaning.networkSocketNumbers")
    expect_equal(meaning.get("source"), "docs/m7/design.md#22-adapter-contracts", "portMeaning.source")


def _validate_ownership(root: Path, manifest: dict) -> None:
    ownership = manifest.get("ownership")
    require(isinstance(ownership, dict), "ownership must be an object")
    expect_equal(ownership.get("integrator"), "M8-0.3", "ownership.integrator")
    require("Queue shared edits through the integrator" in ownership.get("sharedEditRule", ""), "ownership.sharedEditRule")
    pins = ownership.get("ownedFiles")
    require(isinstance(pins, list) and bool(pins), "ownership.ownedFiles must be a nonempty list")
    paths = set()
    for pin in pins:
        validate_file_pin(root, pin, "ownership.ownedFiles")
        require(pin["path"] not in paths, f"ownership.ownedFiles: duplicate pin path {pin['path']}")
        paths.add(pin["path"])
    required = {
        "Cargo.toml",
        "Cargo.lock",
        "deny.toml",
        "supply-chain/approved-graph.toml",
        "crates/pqvcs-cli/Cargo.toml",
        "crates/pqvcs-hosted-net/Cargo.toml",
        "crates/pqvcs-hosted-store/Cargo.toml",
        "crates/pqvcs-hosted-service/Cargo.toml",
    }
    require(required <= paths, "ownership.ownedFiles missing required integrator input: " + ",".join(sorted(required - paths)))
    workspace = load_toml(root / "Cargo.toml")
    members = {f"{member}/Cargo.toml" for member in workspace["workspace"]["members"]}
    require(members <= paths, "ownership.ownedFiles does not pin every workspace manifest: " + ",".join(sorted(members - paths)))
    expect_equal(len(pins), 4 + len(members), "ownership.ownedFiles count")


def _approved_rows(root: Path) -> dict[tuple[str, str], dict]:
    approved = load_toml(root / "supply-chain/approved-graph.toml")
    rows = {}
    for row in approved.get("package", []):
        rows[(row["name"], row["version"])] = row
    return rows


def _validate_package_row(row: dict, approved: dict[tuple[str, str], dict], context: str) -> None:
    require(isinstance(row, dict), f"{context}: package row must be an object")
    for key in ("name", "version", "license", "approvedFeatures", "checksum"):
        require(key in row, f"{context}: missing key {key}")
    approved_row = approved.get((row["name"], row["version"]))
    require(approved_row is not None, f"{context}: package absent from approved graph: {row['name']} {row['version']}")
    expect_equal(row["license"], approved_row["license"], f"{context}.license")
    expect_equal(row["approvedFeatures"], approved_row.get("features", []), f"{context}.approvedFeatures")
    if approved_row.get("kind") == "registry":
        expect_equal(row["checksum"], approved_row.get("checksum"), f"{context}.checksum")
    else:
        expect_equal(row["checksum"], None, f"{context}.workspace checksum")



def _named_rows(rows: object, context: str) -> dict[str, dict]:
    require(isinstance(rows, list), f"{context} must be a list")
    by_name = {}
    for row in rows:
        require(isinstance(row, dict), f"{context}: row must be an object")
        name = row.get("name")
        require(isinstance(name, str) and bool(name), f"{context}: row missing package name")
        require(name not in by_name, f"{context}: duplicate dependency {name}")
        by_name[name] = row
    return by_name

def _validate_dependency_rowset(rows: object, expected: dict[str, dict], approved: dict[tuple[str, str], dict], context: str) -> None:
    require(isinstance(rows, list), f"{context} must be a list")
    by_name = {}
    for row in rows:
        require(isinstance(row, dict), f"{context}: row must be an object")
        require(row.get("name") not in by_name, f"{context}: duplicate dependency {row.get('name')}")
        by_name[row.get("name")] = row
        _validate_package_row(row, approved, f"{context}.{row.get('name')}")
    expect_equal(set(by_name), set(expected), f"{context} dependency set")
    for name, wanted in expected.items():
        row = by_name[name]
        expect_equal(row["version"], wanted["version"], f"{context}.{name}.version")
        expect_equal(row.get("defaultFeatures"), wanted["defaultFeatures"], f"{context}.{name}.defaultFeatures")
        require(set(row.get("requestedFeatures", [])) <= set(row["approvedFeatures"]), f"{context}.{name}: requested feature outside approved universe")
        expect_equal(row.get("requestedFeatures"), wanted["requestedFeatures"], f"{context}.{name}.requestedFeatures")


def _validate_dependency_inputs(root: Path, manifest: dict) -> None:
    section = manifest.get("dependencyQualification")
    require(isinstance(section, dict), "dependencyQualification must be an object")
    review = section.get("review")
    require(isinstance(review, dict), "dependencyQualification.review must be an object")
    expect_equal(review.get("state"), "qualified-for-synthetic-local-m8-development", "dependency review state")
    expect_equal(review.get("independentReview"), False, "dependency review independentReview")
    expect_equal(review.get("securityGateWeakening"), False, "dependency review securityGateWeakening")
    require("production deployment" in review.get("notApprovedFor", []), "dependency review production refusal missing")
    require("external tenant data" in review.get("notApprovedFor", []), "dependency review tenant refusal missing")
    require("1.0 freeze" in review.get("notApprovedFor", []), "dependency review freeze refusal missing")

    approved_toml = load_toml(root / "supply-chain/approved-graph.toml")
    approved_section = section.get("approvedGraph")
    require(isinstance(approved_section, dict), "approvedGraph must be an object")
    validate_file_pin(root, approved_section.get("pin"), "approvedGraph.pin")
    expect_equal(approved_section.get("path"), "supply-chain/approved-graph.toml", "approvedGraph.path")
    expect_equal(approved_section.get("schemaVersion"), approved_toml.get("schema_version"), "approvedGraph.schemaVersion")
    expect_equal(approved_section.get("registry"), approved_toml.get("registry"), "approvedGraph.registry")
    expect_equal(approved_section.get("approvedLicenses"), approved_toml.get("approved_licenses"), "approvedGraph.approvedLicenses")
    expect_equal(approved_section.get("packageCount"), len(approved_toml.get("package", [])), "approvedGraph.packageCount")

    lock_toml = load_toml(root / "Cargo.lock")
    lock_section = section.get("lockfile")
    require(isinstance(lock_section, dict), "lockfile must be an object")
    validate_file_pin(root, lock_section.get("pin"), "lockfile.pin")
    expect_equal(lock_section.get("path"), "Cargo.lock", "lockfile.path")
    expect_equal(lock_section.get("formatVersion"), lock_toml.get("version"), "lockfile.formatVersion")
    expect_equal(lock_section.get("packageCount"), len(lock_toml.get("package", [])), "lockfile.packageCount")
    registry_count = sum(1 for row in lock_toml.get("package", []) if row.get("source"))
    expect_equal(lock_section.get("registryPackageCount"), registry_count, "lockfile.registryPackageCount")

    for key, path in (("workspaceManifest", "Cargo.toml"), ("denyPolicy", "deny.toml")):
        row = section.get(key)
        require(isinstance(row, dict), f"{key} must be an object")
        validate_file_pin(root, row.get("pin"), f"{key}.pin")
        expect_equal(row.get("path"), path, f"{key}.path")

    approved = _approved_rows(root)
    providers = section.get("cryptoProviders")
    require(isinstance(providers, list), "cryptoProviders must be a list")
    expect_equal({row.get("name") for row in providers}, set(EXPECTED_CRYPTO_PROVIDERS), "cryptoProviders set")
    provider_versions = {(row["name"], row["version"]) for row in approved_toml.get("crypto_provider", [])}
    for row in providers:
        wanted = EXPECTED_CRYPTO_PROVIDERS[row["name"]]
        _validate_package_row(row, approved, f"cryptoProviders.{row['name']}")
        expect_equal(row["version"], wanted["version"], f"cryptoProviders.{row['name']}.version")
        expect_equal(row.get("defaultFeatures"), wanted["defaultFeatures"], f"cryptoProviders.{row['name']}.defaultFeatures")
        expect_equal(row.get("requestedFeatures"), wanted["requestedFeatures"], f"cryptoProviders.{row['name']}.requestedFeatures")
        require((row["name"], row["version"]) in provider_versions, f"cryptoProviders.{row['name']}: absent from approved crypto_provider pins")

    transport = section.get("transport")
    require(isinstance(transport, dict), "transport must be an object")
    expect_equal(transport.get("crate"), "pqvcs-hosted-net", "transport.crate")
    expect_equal(transport.get("productionTlsClaim"), "reserved-not-implemented", "transport.productionTlsClaim")
    _validate_dependency_rowset(transport.get("directDependencies"), EXPECTED_TRANSPORT_DEPENDENCIES, approved, "transport.directDependencies")

    storage = section.get("storage")
    require(isinstance(storage, dict), "storage must be an object")
    expect_equal(storage.get("crate"), "pqvcs-hosted-store", "storage.crate")
    _validate_dependency_rowset(storage.get("directDependencies"), EXPECTED_STORAGE_DEPENDENCIES, approved, "storage.directDependencies")

    transitive_by_name = _named_rows(storage.get("criticalTransitiveDependencies"), "storage.criticalTransitiveDependencies")
    expect_equal(set(transitive_by_name), set(EXPECTED_CRITICAL_TRANSITIVE_STORAGE), "storage critical transitive dependency set")
    for name, version in EXPECTED_CRITICAL_TRANSITIVE_STORAGE.items():
        row = transitive_by_name[name]
        _validate_package_row(row, approved, f"storage.criticalTransitiveDependencies.{name}")
        expect_equal(row["version"], version, f"storage.criticalTransitiveDependencies.{name}.version")

    deny_toml = load_toml(root / "deny.toml")
    deny_rows = {row["name"]: row for row in deny_toml.get("bans", {}).get("deny", [])}
    scoped = storage.get("scopedSecondaryCrypto")
    scoped_by_name = _named_rows(scoped, "storage.scopedSecondaryCrypto")
    expect_equal(set(scoped_by_name), set(EXPECTED_SECONDARY_CRYPTO_WRAPPERS), "storage scoped secondary crypto set")
    for row in scoped:
        name = row["name"]
        _validate_package_row(row, approved, f"storage.scopedSecondaryCrypto.{name}")
        expect_equal(row.get("wrappers"), EXPECTED_SECONDARY_CRYPTO_WRAPPERS[name], f"storage.scopedSecondaryCrypto.{name}.wrappers")
        deny_row = deny_rows.get(name)
        require(deny_row is not None, f"deny.toml no longer bans secondary crypto crate {name}")
        expect_equal(deny_row.get("wrappers", []), EXPECTED_SECONDARY_CRYPTO_WRAPPERS[name], f"deny.toml wrappers for {name}")
        require("pinned PostgreSQL" in deny_row.get("reason", ""), f"deny.toml PostgreSQL wrapper reason missing for {name}")

    cli = section.get("cliHostedClient")
    require(isinstance(cli, dict), "cliHostedClient must be an object")
    expect_equal(cli.get("crate"), "pqvcs-cli", "cliHostedClient.crate")
    expect_equal(cli.get("declaredDefaultFeatures"), ["mldsa-context"], "cliHostedClient.declaredDefaultFeatures")
    expect_equal(cli.get("hostedClientCrate"), "pqvcs-hosted-client", "cliHostedClient.hostedClientCrate")
    expect_equal(cli.get("hostedClientActivation"), ["pqvcs-hosted-net"], "cliHostedClient.hostedClientActivation")
    expect_equal(cli.get("forbiddenDefaultNormalDependencies"), DEFAULT_VERIFIER_FORBIDDEN, "cliHostedClient.forbiddenDefaultNormalDependencies")


ENV_CARGO_METADATA_PATH = "ORD_CARGO_METADATA_PATH"
_CARGO_METADATA_CACHE: dict[tuple[str, bool], dict] = {}


def _manifest_fingerprint(root: Path) -> str:
    hasher = hashlib.sha384()
    cargo_toml_path = root / "Cargo.toml"
    cargo_lock_path = root / "Cargo.lock"
    member_manifests: list[Path] = []
    if cargo_toml_path.is_file():
        cargo_toml_bytes = cargo_toml_path.read_bytes()
        hasher.update(b"Cargo.toml\0")
        hasher.update(len(cargo_toml_bytes).to_bytes(8, "big"))
        hasher.update(cargo_toml_bytes)
        try:
            parsed = tomllib.loads(cargo_toml_bytes.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError):
            parsed = {}
        workspace = parsed.get("workspace")
        if isinstance(workspace, dict):
            members = workspace.get("members")
            if isinstance(members, list):
                seen: set[Path] = set()
                for pattern in members:
                    if not isinstance(pattern, str):
                        continue
                    matched = sorted(root.glob(pattern)) if any(ch in pattern for ch in "*?[") else [root / pattern]
                    for member_dir in matched:
                        manifest = member_dir / "Cargo.toml"
                        if manifest.is_file() and manifest not in seen:
                            seen.add(manifest)
                            member_manifests.append(manifest)
    else:
        hasher.update(b"Cargo.toml:missing\0")
    if cargo_lock_path.is_file():
        cargo_lock_bytes = cargo_lock_path.read_bytes()
        hasher.update(b"Cargo.lock\0")
        hasher.update(len(cargo_lock_bytes).to_bytes(8, "big"))
        hasher.update(cargo_lock_bytes)
    else:
        hasher.update(b"Cargo.lock:missing\0")
    for manifest in sorted(member_manifests, key=lambda p: p.relative_to(root).as_posix()):
        rel = manifest.relative_to(root).as_posix().encode("utf-8")
        data = manifest.read_bytes()
        hasher.update(b"member\0")
        hasher.update(rel)
        hasher.update(b"\0")
        hasher.update(len(data).to_bytes(8, "big"))
        hasher.update(data)
    return hasher.hexdigest()


def _load_env_cargo_metadata(root: Path) -> dict | None:
    raw_path = os.environ.get(ENV_CARGO_METADATA_PATH, "").strip()
    if not raw_path:
        return None
    metadata_path = Path(raw_path)
    if not metadata_path.is_file():
        return None
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(metadata, dict):
        return None
    workspace_root = metadata.get("workspace_root")
    if not isinstance(workspace_root, str) or not workspace_root:
        return None
    try:
        if Path(workspace_root).resolve() != root.resolve():
            return None
    except OSError:
        return None
    return metadata


def _cargo_metadata(root_text: str, all_features: bool) -> dict:
    root = Path(root_text)
    cache_key = (_manifest_fingerprint(root), all_features)
    cached = _CARGO_METADATA_CACHE.get(cache_key)
    if cached is not None:
        return cached
    if all_features:
        env_metadata = _load_env_cargo_metadata(root)
        if env_metadata is not None:
            _CARGO_METADATA_CACHE[cache_key] = env_metadata
            return env_metadata
    base_command = ["cargo", "metadata", "--format-version", "1", "--locked"]
    if all_features:
        base_command.append("--all-features")
    completed = subprocess.run(
        [*base_command, "--offline"],
        cwd=root_text,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if completed.returncode != 0:
        completed = subprocess.run(
            base_command,
            cwd=root_text,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    if completed.returncode != 0:
        fail("cargo metadata failed: " + completed.stderr.strip())
    metadata = json.loads(completed.stdout)
    _CARGO_METADATA_CACHE[cache_key] = metadata
    return metadata


def _metadata_parts(metadata: dict) -> tuple[dict[str, dict], dict[str, dict]]:
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    return packages, nodes


def _package_node(metadata: dict, name: str) -> tuple[dict, dict]:
    packages, nodes = _metadata_parts(metadata)
    matches = [package for package in metadata["packages"] if package["name"] == name]
    require(len(matches) == 1, f"cargo metadata package count for {name}: expected 1 got {len(matches)}")
    return matches[0], nodes[matches[0]["id"]]


def _normal_build_dep_names(metadata: dict, node: dict) -> list[str]:
    packages, _nodes = _metadata_parts(metadata)
    names = []
    for dep in node["deps"]:
        if any(kind["kind"] in (None, "build") for kind in dep["dep_kinds"]):
            names.append(packages[dep["pkg"]]["name"])
    return sorted(names)


def _normal_build_closure(metadata: dict, root_name: str) -> set[str]:
    packages, nodes = _metadata_parts(metadata)
    root_package, root_node = _package_node(metadata, root_name)
    seen = {root_package["id"]}
    stack = [root_node]
    names = set()
    while stack:
        node = stack.pop()
        for dep in node["deps"]:
            if not any(kind["kind"] in (None, "build") for kind in dep["dep_kinds"]):
                continue
            if dep["pkg"] in seen:
                continue
            seen.add(dep["pkg"])
            names.add(packages[dep["pkg"]]["name"])
            stack.append(nodes[dep["pkg"]])
    names.discard(root_name)
    return names


def _validate_graph_proofs(root: Path, manifest: dict) -> None:
    proofs = manifest.get("graphProofs")
    require(isinstance(proofs, dict), "graphProofs must be an object")
    metadata_default = _cargo_metadata(str(root), False)
    metadata_all = _cargo_metadata(str(root), True)

    cli_toml = load_toml(root / "crates/pqvcs-cli/Cargo.toml")
    expect_equal(
        cli_toml["features"].get("default"),
        [
            "mldsa-context",
            "pqvcs-cli-core/default",
            "pqvcs-cli-bridge-api/default",
            "pqvcs-cli-wc/default",
            "pqvcs-cli-git/default",
            "pqvcs-cli-runtime/default",
            "pqvcs-cli-hosted/default",
            "pqvcs-cli-engine/default",
            "pqvcs-cli-proof/default",
            "pqvcs-cli-rehearse/default",
            "pqvcs-cli-agent/default",
            "pqvcs-cli-inspect/default",
            "pqvcs-cli-mutate/default",
            "pqvcs-kernel/default",
            "pqvcs-keystore/default",
            "pqvcs-proof-verifier/default",
        ],
        "pqvcs-cli default feature declaration",
    )
    expect_equal(
        cli_toml["features"].get("hosted-client"),
        ["pqvcs-cli-hosted/hosted-client"],
        "pqvcs-cli hosted-client feature declaration",
    )
    cli_hosted_toml = load_toml(root / "crates/pqvcs-cli-hosted/Cargo.toml")
    expect_equal(
        cli_hosted_toml["features"].get("hosted-client"),
        ["dep:pqvcs-hosted-client", "dep:pqvcs-hosted-net", "dep:getrandom"],
        "pqvcs-cli-hosted hosted-client feature declaration",
    )
    for opt_dep in ("pqvcs-hosted-client", "pqvcs-hosted-net", "getrandom"):
        dep_spec = cli_hosted_toml.get("dependencies", {}).get(opt_dep)
        require(isinstance(dep_spec, dict), f"pqvcs-cli-hosted {opt_dep} dependency missing")
        expect_equal(dep_spec.get("optional"), True, f"pqvcs-cli-hosted {opt_dep} optional flag")
    hosted_client_toml = load_toml(root / "crates/pqvcs-hosted-client/Cargo.toml")
    require("pqvcs-hosted-net" in hosted_client_toml.get("dependencies", {}), "pqvcs-hosted-client hosted-net dependency missing")

    default_proof = proofs.get("defaultVerifier")
    require(isinstance(default_proof, dict), "graphProofs.defaultVerifier must be an object")
    expect_equal(default_proof.get("subject"), "pqvcs-cli default verifier", "defaultVerifier.subject")
    expect_equal(default_proof.get("cargoMetadataCommand"), "cargo metadata --format-version 1 --locked", "defaultVerifier.cargoMetadataCommand")
    expect_equal(default_proof.get("hostedClientFeatureAbsent"), True, "defaultVerifier.hostedClientFeatureAbsent")
    expect_equal(default_proof.get("normalBuildHostedEdges"), [], "defaultVerifier.normalBuildHostedEdges")
    expect_equal(default_proof.get("forbiddenNormalDependencyClosure"), [], "defaultVerifier.forbiddenNormalDependencyClosure")
    expect_equal(default_proof.get("forbiddenDependencies"), DEFAULT_VERIFIER_FORBIDDEN, "defaultVerifier.forbiddenDependencies")

    _cli_package, cli_default_node = _package_node(metadata_default, "pqvcs-cli")
    require("hosted-client" not in cli_default_node["features"], "default cargo metadata unexpectedly activates hosted-client")
    direct_default_names = _normal_build_dep_names(metadata_default, cli_default_node)
    hosted_edges = sorted(name for name in direct_default_names if name.startswith("pqvcs-hosted"))
    expect_equal(hosted_edges, [], "actual default verifier hosted normal/build edges")
    closure = _normal_build_closure(metadata_default, "pqvcs-cli")
    forbidden_found = sorted(set(DEFAULT_VERIFIER_FORBIDDEN) & closure)
    expect_equal(forbidden_found, [], "actual default verifier forbidden dependency closure")

    positive = default_proof.get("positiveControl")
    require(isinstance(positive, dict), "defaultVerifier.positiveControl must be an object")
    expect_equal(positive.get("cargoMetadataCommand"), "cargo metadata --format-version 1 --locked --all-features", "positiveControl.cargoMetadataCommand")
    expect_equal(positive.get("hostedClientCratePresent"), True, "positiveControl.hostedClientCratePresent")
    expect_equal(positive.get("hostedClientHostedNetNormalEdge"), True, "positiveControl.hostedClientHostedNetNormalEdge")
    _cli_package, cli_all_node = _package_node(metadata_all, "pqvcs-cli")
    require("hosted-client" in cli_all_node["features"], "all-features metadata does not activate opt-in hosted-client on pqvcs-cli")
    _cli_hosted_package, cli_hosted_all_node = _package_node(metadata_all, "pqvcs-cli-hosted")
    require("hosted-client" in cli_hosted_all_node["features"], "all-features metadata does not activate opt-in hosted-client on pqvcs-cli-hosted")
    cli_hosted_all_deps = _normal_build_dep_names(metadata_all, cli_hosted_all_node)
    require("pqvcs-hosted-client" in cli_hosted_all_deps, "all-features metadata lacks optional pqvcs-hosted-client edge on pqvcs-cli-hosted")
    require("pqvcs-hosted-net" in cli_hosted_all_deps, "all-features metadata lacks optional pqvcs-hosted-net edge on pqvcs-cli-hosted")
    cli_all_closure = _normal_build_closure(metadata_all, "pqvcs-cli")
    require("pqvcs-hosted-client" in cli_all_closure, "all-features metadata lacks pqvcs-hosted-client in pqvcs-cli closure")
    require("pqvcs-hosted-net" in cli_all_closure, "all-features metadata lacks pqvcs-hosted-net in pqvcs-cli closure")
    _hc_package, hc_all_node = _package_node(metadata_all, "pqvcs-hosted-client")
    require("pqvcs-hosted-net" in _normal_build_dep_names(metadata_all, hc_all_node), "all-features metadata lacks hosted-net normal edge on pqvcs-hosted-client")

    sim_proof = proofs.get("noSimulatorInProduction")
    require(isinstance(sim_proof, dict), "graphProofs.noSimulatorInProduction must be an object")
    expect_equal(sim_proof.get("simulator"), "pqvcs-server-sim", "noSimulator.simulator")
    expect_equal(sim_proof.get("productionPackages"), PRODUCTION_GRAPH_ROOTS, "noSimulator.productionPackages")
    expect_equal(sim_proof.get("normalBuildSimulatorEdges"), [], "noSimulator.normalBuildSimulatorEdges")
    expect_equal(sim_proof.get("productionClosureContainsSimulator"), False, "noSimulator.productionClosureContainsSimulator")
    expect_equal(sim_proof.get("firewallViolation"), "ERR_SERVER_SIM_IN_PRODUCTION", "noSimulator.firewallViolation")
    for package_name in PRODUCTION_GRAPH_ROOTS:
        closure = _normal_build_closure(metadata_all, package_name)
        require("pqvcs-server-sim" not in closure, f"pqvcs-server-sim is in the normal/build production closure of {package_name}")
    service_toml = load_toml(root / "crates/pqvcs-hosted-service/Cargo.toml")
    require("pqvcs-server-sim" in service_toml.get("dev-dependencies", {}), "expected hosted-service dev-only simulator control is missing")
    require("pqvcs-server-sim" not in service_toml.get("dependencies", {}), "hosted-service simulator is a normal dependency")

    refusal = sim_proof.get("releaseCompileRefusal")
    require(isinstance(refusal, dict), "noSimulator.releaseCompileRefusal must be an object")
    validate_file_pin(root, refusal.get("pin"), "noSimulator.releaseCompileRefusal.pin")
    expect_equal(refusal.get("path"), "crates/pqvcs-server-sim/src/lib.rs", "releaseCompileRefusal.path")
    source = (root / refusal["path"]).read_text(encoding="utf-8")
    require("#[cfg(not(debug_assertions))]" in source, "server-sim release cfg guard missing")
    require("compile_error!" in source, "server-sim release compile_error missing")

    runtime = sim_proof.get("runtimeAdapterRefusal")
    require(isinstance(runtime, dict), "noSimulator.runtimeAdapterRefusal must be an object")
    validate_file_pin(root, runtime.get("pin"), "noSimulator.runtimeAdapterRefusal.pin")
    expect_equal(runtime.get("path"), "crates/pqvcs-server-foundation/src/seams.rs", "runtimeAdapterRefusal.path")
    expect_equal(runtime.get("adapterKind"), "AdapterKind::Simulation", "runtimeAdapterRefusal.adapterKind")
    expect_equal(runtime.get("productionGuard"), "ensure_adapter_profile", "runtimeAdapterRefusal.productionGuard")
    expect_equal(runtime.get("error"), "ERR_SIMULATION_ADAPTER_IN_PRODUCTION", "runtimeAdapterRefusal.error")
    seams = (root / runtime["path"]).read_text(encoding="utf-8")
    for pattern in ("pub enum AdapterKind", "Simulation", "pub fn ensure_adapter_profile", "ERR_SIMULATION_ADAPTER_IN_PRODUCTION"):
        require(pattern in seams, f"runtime adapter refusal source missing {pattern}")

    rejection = proofs.get("unapprovedGraphChanges")
    require(isinstance(rejection, dict), "graphProofs.unapprovedGraphChanges must be an object")
    expect_equal(rejection.get("enforcement"), "pqvcs-build-firewall locked dependency qualification", "unapprovedGraphChanges.enforcement")
    expect_equal(
        rejection.get("inputs"),
        [
            "Cargo.toml",
            "Cargo.lock",
            "crates/*/Cargo.toml",
            "supply-chain/approved-graph.toml",
            "deny.toml",
        ],
        "unapprovedGraphChanges.inputs",
    )
    expected_rejections = [
        "missing approved package",
        "version or checksum mutation",
        "non-registry source",
        "unapproved license",
        "feature outside approved universe",
        "non-exact dependency pin",
    ]
    expect_equal(rejection.get("rejections"), expected_rejections, "unapprovedGraphChanges.rejections")
    expect_equal(rejection.get("integratorOwnedPinDigestsEnforced"), True, "unapprovedGraphChanges.integratorOwnedPinDigestsEnforced")


def _pin_paths(pins: object, context: str) -> dict[str, dict]:
    require(isinstance(pins, list), f"{context} must be a list")
    by_path = {}
    for pin in pins:
        require(isinstance(pin, dict), f"{context}: pin must be an object")
        require(pin.get("path") not in by_path, f"{context}: duplicate path {pin.get('path')}")
        by_path[pin.get("path")] = pin
    return by_path


def _validate_port_row(root: Path, row: dict) -> None:
    port_id = row.get("id")
    context = f"integrationPorts.{port_id}"
    require(port_id in EXPECTED_PORT_IDS, f"unknown integration port id {port_id}")
    expect_equal(row.get("contract"), EXPECTED_PORT_CONTRACTS[port_id], f"{context}.contract")
    expect_equal(row.get("ownerTasks"), EXPECTED_PORT_OWNERS[port_id], f"{context}.ownerTasks")
    expect_equal(row.get("registrationOwner"), "M8-0.3", f"{context}.registrationOwner")
    expect_equal(row.get("simulationAllowedInProduction"), False, f"{context}.simulationAllowedInProduction")
    require(isinstance(row.get("consumerTasks"), list) and bool(row["consumerTasks"]), f"{context}.consumerTasks must be nonempty")
    require(isinstance(row.get("rules"), list) and len(row["rules"]) >= 2, f"{context}.rules must record at least two rules")

    spec = PORT_SOURCE_REQUIREMENTS[port_id]
    for key in ("definitionPins", "implementationPins"):
        pins = _pin_paths(row.get(key), f"{context}.{key}")
        expect_equal(set(pins), set(spec[key]), f"{context}.{key} path set")
        for path, pin in pins.items():
            validate_file_pin(root, pin, f"{context}.{key}")
            source = (root / path).read_text(encoding="utf-8")
            for pattern in spec[key][path]:
                require(pattern in source, f"{context}: required symbol missing in {path}: {pattern}")

    absent = row.get("absentSymbols")
    require(isinstance(absent, list), f"{context}.absentSymbols must be a list")
    absent_by_path = {}
    for entry in absent:
        require(isinstance(entry, dict), f"{context}.absentSymbols entry must be an object")
        validate_file_pin(root, entry.get("pin"), f"{context}.absentSymbols.pin")
        absent_by_path[entry.get("path")] = entry
    expect_equal(set(absent_by_path), set(spec["absentSymbols"]), f"{context}.absentSymbols path set")
    for path, entry in absent_by_path.items():
        source = (root / path).read_text(encoding="utf-8")
        expect_equal(entry.get("symbols"), spec["absentSymbols"][path], f"{context}.absentSymbols.{path}")
        for symbol in spec["absentSymbols"][path]:
            require(symbol not in source, f"{context}: future symbol unexpectedly already exists in {path}: {symbol}")

    if port_id == "service-clock-terms-source":
        expect_equal(row.get("reservationKind"), "reserved-future", f"{context}.reservationKind")
        expect_equal(row.get("implementationStatus"), "reserved; no production implementation at this baseline", f"{context}.implementationStatus")
    else:
        expect_equal(row.get("reservationKind"), "existing-contract", f"{context}.reservationKind")
        require("development" in row.get("implementationStatus", "") or "implemented" in row.get("implementationStatus", ""), f"{context}.implementationStatus must be explicit")


def _validate_ports(root: Path, manifest: dict) -> None:
    rows = manifest.get("integrationPorts")
    require(isinstance(rows, list), "integrationPorts must be a list")
    ids = [row.get("id") for row in rows if isinstance(row, dict)]
    require(len(ids) == len(set(ids)), "integrationPorts duplicate id")
    expect_equal(set(ids), EXPECTED_PORT_IDS, "integrationPorts id set")
    expect_equal(len(rows), len(EXPECTED_PORT_IDS), "integrationPorts count")
    for row in rows:
        require(isinstance(row, dict), "integrationPorts row must be an object")
        _validate_port_row(root, row)


def _validate_verification(manifest: dict) -> None:
    verification = manifest.get("verification")
    require(isinstance(verification, dict), "verification must be an object")
    for key, expected in EXPECTED_VERIFICATION.items():
        expect_equal(verification.get(key), expected, f"verification.{key}")
    require("scripts/check.sh" in verification.get("workspaceCheckIntentionallyNotRun", ""), "workspace check scope statement missing")


EXPECTED_TOP_LEVEL_KEYS = {
    "schema",
    "task",
    "scrum",
    "title",
    "status",
    "acceptanceCriteria",
    "base",
    "boundary",
    "portMeaning",
    "ownership",
    "dependencyQualification",
    "graphProofs",
    "integrationPorts",
    "verification",
}


def validate_manifest(manifest: dict, root: Path) -> None:
    require(isinstance(manifest, dict), "registration map must be a JSON object")
    require(set(manifest) == EXPECTED_TOP_LEVEL_KEYS, "top-level registration map keys changed")
    _validate_header_and_boundary(manifest)
    _validate_ownership(root, manifest)
    _validate_dependency_inputs(root, manifest)
    _validate_graph_proofs(root, manifest)
    _validate_ports(root, manifest)
    _validate_verification(manifest)


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    validate_manifest(load_manifest(root), root)
    print("M8 integration-port registration map passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
