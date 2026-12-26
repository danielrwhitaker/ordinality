#!/usr/bin/env python3
"""Out-of-harness disposable W3 topology starter and ORD_M7_TEST_PROFILE generator.

Pure Python 3 standard library, cross-platform (Linux + Windows).
Generates ephemeral TLS 1.3 leaf certificates, SHA-384 identity pins, and a
nonsecret ORD_M7_TEST_PROFILE JSON document bound strictly to loopback for the
M8 disposable local lab.

This script is NOT part of the qualification harness and never grants G1/G3
admission, freeze approval, or production deployment authority.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

PROFILE_SCHEMA = "pqvcs/m7-test-profile/v1"
M8_ADAPTER_PROFILE_SCHEMA = "pqvcs/m8-adapter-profile/v1"
M8_PROFILE_OVERLAY_KEY = "m8"
DISPOSABLE_ENVIRONMENT = "m7-disposable-qualification"
M8_DISPOSABLE_TOPOLOGY = "m8-disposable-local-lab"
DEFAULT_PG_IMAGE = "postgres:16-alpine"

SHA384_RE = re.compile(r"^sha384:[0-9a-f]{96}$")
CREDENTIAL_REF_RE = re.compile(r"^secretref://m7q/[a-z0-9][a-z0-9/_-]{0,119}$")

# 4 core services + 4 witness operators = 8 logical endpoints in M7/M8 contract.
CORE_SERVICES: tuple[tuple[str, str, str, int, str], ...] = (
    # (profile_key, logical_id, scheme, default_port, binary_name)
    ("hostedService", "SVC-HOSTED-01", "https", 18443, "pqvcs_m8_production_service"),
    ("postgres", "STORE-PG-01", "postgresql", 15432, "postgres"),
    ("backupCustody", "BACKUP-CUSTODY-01", "https", 18444, "pqvcs-hosted-service"),
    ("telemetry", "TELEMETRY-01", "https", 18445, "pqvcs-hosted-service"),
)

WITNESS_SERVICES: tuple[tuple[str, str, int, str], ...] = (
    ("WITNESS-OP-01", "https", 18451, "pqvcs-hosted-service"),
    ("WITNESS-OP-02", "https", 18452, "pqvcs-hosted-service"),
    ("WITNESS-OP-03", "https", 18453, "pqvcs-hosted-service"),
    ("WITNESS-OP-04", "https", 18454, "pqvcs-hosted-service"),
)

ALL_LOGICAL_IDS: tuple[str, ...] = tuple(
    [row[1] for row in CORE_SERVICES] + [row[0] for row in WITNESS_SERVICES]
)

FIXTURE_IDS: dict[str, list[str]] = {
    "tenants": ["TEAM-ALPHA", "TEAM-BETA"],
    "clients": ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"],
    "repositories": ["REPO-ALPHA", "REPO-BETA"],
    "targets": ["TARGET-ALPHA", "TARGET-BETA"],
}

SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"\b(?:sk|pk|ghp|gho|github_pat|AKIA)[_-]?[A-Za-z0-9]{16,}"),
)

SECRET_KEY_SUBSTRINGS: tuple[str, ...] = (
    "privatekey",
    "private_key",
    "password",
    "passwd",
    "accesstoken",
    "access_token",
    "bearertoken",
    "bearer_token",
    "secretkey",
    "secret_key",
)


class LabError(RuntimeError):
    """Structured fail-closed error raised by m8_lab operations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def default_lab_dir() -> Path:
    """Return a user-independent default lab directory under the OS tempdir."""
    return Path(tempfile.gettempdir()) / "pqvcs-m8-lab"


def find_openssl() -> str | None:
    """Locate an openssl executable without hardcoded user or home paths."""
    found = shutil.which("openssl")
    if found:
        return found
    git_exe = shutil.which("git")
    if git_exe:
        git_path = Path(git_exe).resolve()
        # Git for Windows ships openssl at <git-root>/usr/bin/openssl.exe.
        for candidate in (
            git_path.parent.parent / "usr" / "bin" / "openssl.exe",
            git_path.parent.parent / "usr" / "bin" / "openssl",
            git_path.parent / "openssl.exe",
            git_path.parent / "openssl",
        ):
            if candidate.is_file():
                return str(candidate)
    return None


def sha384_bytes(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def sha384_file(path: Path) -> str:
    digest = hashlib.sha384()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return "sha384:" + digest.hexdigest()


def _chmod_private(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _chmod_private_dir(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def generate_ephemeral_leaf_cert(
    openssl_bin: str,
    logical_id: str,
    host: str,
    cert_path: Path,
    key_path: Path,
    days: int = 1,
) -> str:
    """Generate a self-signed ECDSA P-256 TLS 1.3 leaf cert and return its SHA-384 pin."""
    san_entry = f"IP:{host}" if _is_ip_literal(host) else f"DNS:{host}"
    ext_cfg = (
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ext\n"
        "prompt = no\n"
        "[dn]\n"
        f"CN = {logical_id}.m8-lab.internal\n"
        "[v3_ext]\n"
        "basicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth, clientAuth\n"
        f"subjectAltName = {san_entry}\n"
    )
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".cnf", delete=False, encoding="utf-8"
    ) as cfg_file:
        cfg_file.write(ext_cfg)
        cfg_path = Path(cfg_file.name)
    try:
        cmd = [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-sha384",
            "-days",
            str(days),
            "-config",
            str(cfg_path),
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise LabError(
                "ERR_M8_LAB_CERT_GEN",
                f"openssl failed for {logical_id} (exit {result.returncode})",
            )
    finally:
        try:
            cfg_path.unlink()
        except OSError:
            pass

    _chmod_private(key_path)
    return sha384_file(cert_path)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_production_label(text: str) -> bool:
    labels = [label for label in re.split(r"[^a-z0-9]+", text.lower()) if label]
    return (
        "prod" in labels
        or "production" in labels
        or any(label.startswith("prod-") or label.endswith("-prod") for label in labels)
    )


def _scan_for_secrets(node: Any, path: str = "$") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            lowered = str(key).lower()
            if any(token in lowered for token in SECRET_KEY_SUBSTRINGS):
                raise LabError(
                    "ERR_M8_LAB_SECRET_IN_PROFILE",
                    f"forbidden secret-bearing key at {path}.{key}",
                )
            _scan_for_secrets(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _scan_for_secrets(item, f"{path}[{idx}]")
    elif isinstance(node, str):
        for pattern in SECRET_VALUE_PATTERNS:
            if pattern.search(node):
                raise LabError(
                    "ERR_M8_LAB_SECRET_IN_PROFILE",
                    f"secret-shaped value detected at {path}",
                )


def _cred_ref(slug: str) -> str:
    return f"secretref://m7q/m8-lab/{slug}"


def _build_independence_map() -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for logical_id in ALL_LOGICAL_IDS:
        slug = logical_id.lower()
        result[logical_id] = {
            "administration": f"m8-lab-admin-{slug}",
            "access": f"m8-lab-access-{slug}",
            "failureDomain": f"m8-lab-fd-{slug}",
            "keyCustody": f"m8-lab-kc-{slug}",
        }
    return result


def _repo_relative_bin_path(binary_name: str, windows: bool = False) -> str:
    suffix = ".exe" if windows else ""
    return f"target/release/{binary_name}{suffix}"


def _placeholder_digest(label: str) -> str:
    return sha384_bytes(f"pqvcs-m8-lab-unbuilt:{label}".encode("utf-8"))


def _pin_for_binary(repo_root: Path | None, binary_name: str) -> dict[str, str]:
    is_win = os.name == "nt"
    rel = _repo_relative_bin_path(binary_name, windows=is_win)
    if repo_root is not None:
        for candidate_rel in (
            f"target/release/{binary_name}{'.exe' if is_win else ''}",
            f"target/debug/{binary_name}{'.exe' if is_win else ''}",
        ):
            candidate = repo_root / candidate_rel
            if candidate.is_file():
                return {"path": candidate_rel, "sha384": sha384_file(candidate)}
    return {"path": rel, "sha384": _placeholder_digest(binary_name)}


def init_lab(
    lab_dir: Path,
    *,
    host: str = "127.0.0.1",
    base_port: int | None = None,
    repo_root: Path | None = None,
    authorization_ref: str = "local-lab-disposable-w3",
    pg_image: str = DEFAULT_PG_IMAGE,
) -> dict[str, Any]:
    """Create ephemeral TLS 1.3 leaf certs, SHA-384 pins, and ORD_M7_TEST_PROFILE."""
    if not _is_ip_literal(host):
        raise LabError(
            "ERR_M8_LAB_HOST",
            f"host must be a loopback IP literal (got {host!r})",
        )
    ip_addr = ipaddress.ip_address(host)
    if not ip_addr.is_loopback:
        raise LabError(
            "ERR_M8_LAB_HOST",
            f"host must be loopback-only (got {host!r})",
        )
    if _is_production_label(authorization_ref):
        raise LabError(
            "ERR_M8_LAB_AUTH_REF",
            "authorizationRef must not carry production labels",
        )

    openssl_bin = find_openssl()
    if openssl_bin is None:
        raise LabError(
            "ERR_M8_LAB_OPENSSL_MISSING",
            "openssl executable not found on PATH; cannot generate TLS 1.3 leaf certificates",
        )

    lab_dir = lab_dir.resolve()
    certs_dir = lab_dir / "certs"
    secrets_dir = lab_dir / "secrets"
    data_dir = lab_dir / "data"
    pids_dir = lab_dir / "pids"
    logs_dir = lab_dir / "logs"
    for directory in (lab_dir, certs_dir, data_dir, pids_dir, logs_dir):
        directory.mkdir(parents=True, exist_ok=True)
    secrets_dir.mkdir(parents=True, exist_ok=True)
    _chmod_private_dir(secrets_dir)

    # Generate ephemeral random PostgreSQL password stored strictly under secrets/.
    pg_password = secrets.token_urlsafe(32)
    pg_password_file = secrets_dir / "pg-password.secret"
    pg_password_file.write_text(pg_password + "\n", encoding="utf-8")
    _chmod_private(pg_password_file)

    # Generate ephemeral certs and SHA-384 pins for all 8 logical identities.
    cert_pins: dict[str, str] = {}
    for idx, logical_id in enumerate(ALL_LOGICAL_IDS):
        cert_path = certs_dir / f"{logical_id.lower()}.crt.pem"
        key_path = secrets_dir / f"{logical_id.lower()}.key.pem"
        cert_pins[logical_id] = generate_ephemeral_leaf_cert(
            openssl_bin=openssl_bin,
            logical_id=logical_id,
            host=ip_addr.compressed,
            cert_path=cert_path,
            key_path=key_path,
        )

    # Assign distinct loopback ports.
    if base_port is not None:
        if base_port < 1024 or base_port + len(ALL_LOGICAL_IDS) > 65535:
            raise LabError("ERR_M8_LAB_PORT", f"base_port out of range: {base_port}")
        ports = {
            logical_id: base_port + i for i, logical_id in enumerate(ALL_LOGICAL_IDS)
        }
    else:
        ports = {}
        for _, logical_id, _, default_port, _ in CORE_SERVICES:
            ports[logical_id] = default_port
        for logical_id, _, default_port, _ in WITNESS_SERVICES:
            ports[logical_id] = default_port

    formatted_host = f"[{ip_addr.compressed}]" if ip_addr.version == 6 else ip_addr.compressed

    services_obj: dict[str, Any] = {}
    credential_refs: dict[str, str] = {
        "CLIENT-A1": _cred_ref("client-a1"),
        "CLIENT-A2": _cred_ref("client-a2"),
        "CLIENT-B1": _cred_ref("client-b1"),
        "CLIENT-B2": _cred_ref("client-b2"),
    }

    for profile_key, logical_id, scheme, _, _ in CORE_SERVICES:
        c_ref = _cred_ref(logical_id.lower())
        services_obj[profile_key] = {
            "logicalId": logical_id,
            "endpoint": f"{scheme}://{formatted_host}:{ports[logical_id]}",
            "identityDigest": cert_pins[logical_id],
            "credentialRef": c_ref,
        }
        credential_refs[profile_key] = c_ref

    witness_list: list[dict[str, str]] = []
    for logical_id, scheme, _, _ in WITNESS_SERVICES:
        witness_list.append(
            {
                "logicalId": logical_id,
                "endpoint": f"{scheme}://{formatted_host}:{ports[logical_id]}",
                "identityDigest": cert_pins[logical_id],
                "credentialRef": _cred_ref(logical_id.lower()),
            }
        )
    services_obj["witnessOperators"] = witness_list

    adapter_pin = _pin_for_binary(repo_root, "pqvcs_m8_production_adapter")
    adapter_pin_obj = {
        "kind": "production-adapter",
        "path": adapter_pin["path"],
        "sha384": adapter_pin["sha384"],
    }
    daemon_pin = _pin_for_binary(repo_root, "pqvcs-hosted-service")
    binary_pins = {
        "hosted-service": _pin_for_binary(repo_root, "pqvcs_m8_production_service"),
        "backup-custody": dict(daemon_pin),
        "telemetry-server": dict(daemon_pin),
        "witness-operator": dict(daemon_pin),
    }

    resolutions = {
        logical_id: [ip_addr.compressed] for logical_id in ALL_LOGICAL_IDS
    }

    profile: dict[str, Any] = {
        "schema": PROFILE_SCHEMA,
        "environment": DISPOSABLE_ENVIRONMENT,
        "production": False,
        "externalRoute": "none",
        "destructionAuthorized": True,
        "authorizationRef": authorization_ref,
        "services": services_obj,
        "fixtureIds": FIXTURE_IDS,
        "runners": {
            "linux": "scripts/m7-native-rehearsal.py",
            "windows": "scripts/m7-native-rehearsal.py",
        },
        "credentialRefs": credential_refs,
        M8_PROFILE_OVERLAY_KEY: {
            "schema": M8_ADAPTER_PROFILE_SCHEMA,
            "overlay": M8_DISPOSABLE_TOPOLOGY,
            "adapterRunner": adapter_pin_obj,
            "binaryPins": binary_pins,
            "independence": _build_independence_map(),
            "resolutions": resolutions,
        },
    }

    # Self-validate before writing.
    validate_profile(profile)

    profile_path = lab_dir / "profile.json"
    profile_path.write_text(json.dumps(profile, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    # Write nonsecret Docker PostgreSQL 16+ TLS 1.3 helper config (no password literal).
    pg_config = {
        "image": pg_image,
        "containerName": "pqvcs-m8-lab-pg",
        "bindHost": ip_addr.compressed,
        "port": ports["STORE-PG-01"],
        "database": "pqvcs_m8_lab",
        "user": "pqvcs_lab",
        "passwordFile": str(pg_password_file.name),
        "certFile": "store-pg-01.crt.pem",
        "keyFile": "store-pg-01.key.pem",
        "minTlsProtocol": "TLSv1.3",
        "requireSsl": True,
    }
    (lab_dir / "postgres-docker.json").write_text(
        json.dumps(pg_config, indent=2) + "\n", encoding="utf-8"
    )

    return {
        "labDir": str(lab_dir),
        "profilePath": str(profile_path),
        "certCount": len(cert_pins),
        "logicalIds": list(ALL_LOGICAL_IDS),
        "profileDigest": sha384_file(profile_path),
    }


def _validate_endpoint_entry(
    entry: Any,
    expected_logical_id: str,
    expected_scheme: str,
    path: str,
) -> tuple[str, int, str, str]:
    if not isinstance(entry, dict):
        raise LabError("ERR_M8_LAB_PROFILE", f"{path} must be an object")
    required = {"logicalId", "endpoint", "identityDigest", "credentialRef"}
    if set(entry.keys()) != required:
        raise LabError("ERR_M8_LAB_PROFILE", f"{path} keys must be {sorted(required)}")

    logical_id = entry["logicalId"]
    if logical_id != expected_logical_id:
        raise LabError(
            "ERR_M8_LAB_PROFILE",
            f"{path}.logicalId expected {expected_logical_id!r}, got {logical_id!r}",
        )
    if _is_production_label(logical_id):
        raise LabError("ERR_M8_LAB_PROD_LABEL", f"{path}.logicalId carries production label")

    endpoint = entry["endpoint"]
    if not isinstance(endpoint, str) or not endpoint:
        raise LabError("ERR_M8_LAB_PROFILE", f"{path}.endpoint must be a non-empty string")
    parsed = urlparse(endpoint)
    if parsed.scheme != expected_scheme:
        raise LabError(
            "ERR_M8_LAB_ENDPOINT",
            f"{path}.endpoint scheme must be {expected_scheme!r}, got {parsed.scheme!r}",
        )
    if parsed.username is not None or parsed.password is not None:
        raise LabError(
            "ERR_M8_LAB_SECRET_IN_PROFILE",
            f"{path}.endpoint must not embed userinfo/credentials",
        )
    if parsed.query or parsed.fragment:
        raise LabError(
            "ERR_M8_LAB_ENDPOINT",
            f"{path}.endpoint must not contain query or fragment",
        )
    host = parsed.hostname
    if host is None:
        raise LabError("ERR_M8_LAB_ENDPOINT", f"{path}.endpoint missing host")
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError as exc:
        raise LabError(
            "ERR_M8_LAB_ENDPOINT",
            f"{path}.endpoint host must be a loopback IP literal (got {host!r})",
        ) from exc
    if not addr.is_loopback:
        raise LabError(
            "ERR_M8_LAB_ENDPOINT",
            f"{path}.endpoint must be loopback-only (got {addr.compressed})",
        )
    port = parsed.port
    if port is None or port < 1 or port > 65535:
        raise LabError("ERR_M8_LAB_ENDPOINT", f"{path}.endpoint must pin an explicit port")
    if expected_scheme == "https" and parsed.path not in ("", "/"):
        raise LabError(
            "ERR_M8_LAB_ENDPOINT",
            f"{path}.endpoint must not contain an operation path",
        )

    identity_digest = entry["identityDigest"]
    if not isinstance(identity_digest, str) or not SHA384_RE.fullmatch(identity_digest):
        raise LabError(
            "ERR_M8_LAB_TLS_PIN",
            f"{path}.identityDigest must match sha384:<96 lowercase hex>",
        )

    cred_ref = entry["credentialRef"]
    if not isinstance(cred_ref, str) or not CREDENTIAL_REF_RE.fullmatch(cred_ref):
        raise LabError(
            "ERR_M8_LAB_CRED_REF",
            f"{path}.credentialRef must be a nonsecret secretref://m7q/... URI",
        )

    return addr.compressed, port, identity_digest, cred_ref


def validate_profile(profile: Any) -> dict[str, Any]:
    """Validate profile JSON against disposable-topology-contract.md and M7/M8 overlay."""
    _scan_for_secrets(profile, "$")
    if not isinstance(profile, dict):
        raise LabError("ERR_M8_LAB_PROFILE", "profile root must be a JSON object")

    expected_top_keys = {
        "schema",
        "environment",
        "production",
        "externalRoute",
        "destructionAuthorized",
        "authorizationRef",
        "services",
        "fixtureIds",
        "runners",
        "credentialRefs",
        M8_PROFILE_OVERLAY_KEY,
    }
    missing = expected_top_keys - set(profile.keys())
    unknown = set(profile.keys()) - expected_top_keys
    if missing:
        raise LabError("ERR_M8_LAB_PROFILE", f"missing top-level keys: {sorted(missing)}")
    if unknown:
        raise LabError("ERR_M8_LAB_PROFILE", f"unknown top-level keys: {sorted(unknown)}")

    if profile["schema"] != PROFILE_SCHEMA:
        raise LabError("ERR_M8_LAB_PROFILE", f"schema must be {PROFILE_SCHEMA!r}")
    if profile["environment"] != DISPOSABLE_ENVIRONMENT:
        raise LabError("ERR_M8_LAB_PROFILE", f"environment must be {DISPOSABLE_ENVIRONMENT!r}")
    if profile["production"] is not False:
        raise LabError("ERR_M8_LAB_PROD_TARGET", "production must be false")
    if profile["externalRoute"] != "none":
        raise LabError("ERR_M8_LAB_EXTERNAL_ROUTE", "externalRoute must be 'none'")
    if profile["destructionAuthorized"] is not True:
        raise LabError("ERR_M8_LAB_AUTH", "destructionAuthorized must be true")
    auth_ref = profile["authorizationRef"]
    if not isinstance(auth_ref, str) or not auth_ref.strip():
        raise LabError("ERR_M8_LAB_AUTH", "authorizationRef must be a non-empty string")
    if _is_production_label(auth_ref):
        raise LabError("ERR_M8_LAB_PROD_LABEL", "authorizationRef must not be production-labelled")

    services = profile["services"]
    if not isinstance(services, dict):
        raise LabError("ERR_M8_LAB_PROFILE", "$.services must be an object")
    expected_service_keys = {"hostedService", "postgres", "backupCustody", "telemetry", "witnessOperators"}
    if set(services.keys()) != expected_service_keys:
        raise LabError("ERR_M8_LAB_PROFILE", f"$.services keys must be {sorted(expected_service_keys)}")

    seen_ports: set[int] = set()
    seen_digests: set[str] = set()
    seen_cred_refs: set[str] = set()
    resolved_ip_by_id: dict[str, str] = {}

    def _record(logical_id: str, ip_text: str, port: int, digest: str, cred_ref: str) -> None:
        if port in seen_ports:
            raise LabError("ERR_M8_LAB_PORT_COLLISION", f"duplicate port {port} on {logical_id}")
        if digest in seen_digests:
            raise LabError("ERR_M8_LAB_TLS_PIN_REUSE", f"duplicate identityDigest on {logical_id}")
        if cred_ref in seen_cred_refs:
            raise LabError("ERR_M8_LAB_CRED_REF_REUSE", f"duplicate credentialRef on {logical_id}")
        seen_ports.add(port)
        seen_digests.add(digest)
        seen_cred_refs.add(cred_ref)
        resolved_ip_by_id[logical_id] = ip_text

    for profile_key, logical_id, scheme, _, _ in CORE_SERVICES:
        ip_text, port, digest, cred_ref = _validate_endpoint_entry(
            services[profile_key], logical_id, scheme, f"$.services.{profile_key}"
        )
        _record(logical_id, ip_text, port, digest, cred_ref)

    witnesses = services["witnessOperators"]
    if not isinstance(witnesses, list) or len(witnesses) != len(WITNESS_SERVICES):
        raise LabError(
            "ERR_M8_LAB_PROFILE",
            f"$.services.witnessOperators must contain exactly {len(WITNESS_SERVICES)} entries",
        )
    for idx, (logical_id, scheme, _, _) in enumerate(WITNESS_SERVICES):
        ip_text, port, digest, cred_ref = _validate_endpoint_entry(
            witnesses[idx], logical_id, scheme, f"$.services.witnessOperators[{idx}]"
        )
        _record(logical_id, ip_text, port, digest, cred_ref)

    # Validate top-level credentialRefs match core services and are distinct from clients.
    cred_map = profile["credentialRefs"]
    if not isinstance(cred_map, dict):
        raise LabError("ERR_M8_LAB_PROFILE", "$.credentialRefs must be an object")
    expected_cred_keys = {
        "CLIENT-A1",
        "CLIENT-A2",
        "CLIENT-B1",
        "CLIENT-B2",
        "hostedService",
        "postgres",
        "backupCustody",
        "telemetry",
    }
    if set(cred_map.keys()) != expected_cred_keys:
        raise LabError("ERR_M8_LAB_PROFILE", f"$.credentialRefs keys must be {sorted(expected_cred_keys)}")
    client_refs: set[str] = set()
    for client_key in ("CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"):
        val = cred_map[client_key]
        if not isinstance(val, str) or not CREDENTIAL_REF_RE.fullmatch(val):
            raise LabError("ERR_M8_LAB_CRED_REF", f"invalid credentialRef for {client_key}")
        if val in client_refs or val in seen_cred_refs:
            raise LabError("ERR_M8_LAB_CRED_REF_REUSE", f"shared credentialRef on {client_key}")
        client_refs.add(val)
    for service_key in ("hostedService", "postgres", "backupCustody", "telemetry"):
        if cred_map[service_key] != services[service_key]["credentialRef"]:
            raise LabError(
                "ERR_M8_LAB_CRED_REF",
                f"$.credentialRefs.{service_key} does not match endpoint credentialRef",
            )

    # Validate M8 overlay.
    overlay = profile[M8_PROFILE_OVERLAY_KEY]
    if not isinstance(overlay, dict):
        raise LabError("ERR_M8_LAB_PROFILE", "$.m8 must be an object")
    expected_overlay_keys = {
        "schema",
        "overlay",
        "adapterRunner",
        "binaryPins",
        "independence",
        "resolutions",
    }
    if set(overlay.keys()) != expected_overlay_keys:
        raise LabError("ERR_M8_LAB_PROFILE", f"$.m8 keys must be {sorted(expected_overlay_keys)}")
    if overlay["schema"] != M8_ADAPTER_PROFILE_SCHEMA:
        raise LabError("ERR_M8_LAB_PROFILE", f"$.m8.schema must be {M8_ADAPTER_PROFILE_SCHEMA!r}")
    if overlay["overlay"] != M8_DISPOSABLE_TOPOLOGY:
        raise LabError("ERR_M8_LAB_PROFILE", f"$.m8.overlay must be {M8_DISPOSABLE_TOPOLOGY!r}")

    adapter_runner = overlay["adapterRunner"]
    if not isinstance(adapter_runner, dict) or adapter_runner.get("kind") != "production-adapter":
        raise LabError("ERR_M8_LAB_PROFILE", "$.m8.adapterRunner.kind must be 'production-adapter'")
    if not isinstance(adapter_runner.get("sha384"), str) or not SHA384_RE.fullmatch(adapter_runner["sha384"]):
        raise LabError("ERR_M8_LAB_PROFILE", "$.m8.adapterRunner.sha384 invalid")

    binary_pins = overlay["binaryPins"]
    if not isinstance(binary_pins, dict) or not binary_pins:
        raise LabError("ERR_M8_LAB_PROFILE", "$.m8.binaryPins must be a non-empty object")
    for name, pin in binary_pins.items():
        if not isinstance(pin, dict) or not isinstance(pin.get("sha384"), str) or not SHA384_RE.fullmatch(pin["sha384"]):
            raise LabError("ERR_M8_LAB_PROFILE", f"$.m8.binaryPins.{name}.sha384 invalid")

    independence = overlay["independence"]
    if not isinstance(independence, dict) or set(independence.keys()) != set(ALL_LOGICAL_IDS):
        raise LabError("ERR_M8_LAB_PROFILE", "$.m8.independence must cover all logical identities")
    dimensions = ("administration", "access", "failureDomain", "keyCustody")
    for dim in dimensions:
        values: list[str] = []
        for logical_id in ALL_LOGICAL_IDS:
            row = independence[logical_id]
            if not isinstance(row, dict) or set(row.keys()) != set(dimensions):
                raise LabError("ERR_M8_LAB_PROFILE", f"$.m8.independence.{logical_id} invalid")
            val = row[dim]
            if not isinstance(val, str) or not val or len(val) > 128 or _is_production_label(val):
                raise LabError("ERR_M8_LAB_PROFILE", f"$.m8.independence.{logical_id}.{dim} invalid")
            values.append(val)
        if len(values) != len(set(values)):
            raise LabError("ERR_M8_LAB_INDEPENDENCE", f"duplicate independence value in dimension {dim}")

    resolutions = overlay["resolutions"]
    if not isinstance(resolutions, dict) or set(resolutions.keys()) != set(ALL_LOGICAL_IDS):
        raise LabError("ERR_M8_LAB_PROFILE", "$.m8.resolutions must cover all logical identities")
    for logical_id in ALL_LOGICAL_IDS:
        addrs = resolutions[logical_id]
        if not isinstance(addrs, list) or not addrs or len(addrs) > 8 or len(addrs) != len(set(addrs)):
            raise LabError("ERR_M8_LAB_PROFILE", f"$.m8.resolutions.{logical_id} invalid")
        for addr_text in addrs:
            try:
                addr = ipaddress.ip_address(addr_text)
            except ValueError as exc:
                raise LabError("ERR_M8_LAB_ENDPOINT", f"resolution {addr_text!r} is not an IP literal") from exc
            if not addr.is_loopback:
                raise LabError("ERR_M8_LAB_ENDPOINT", f"resolution {addr_text!r} is not loopback")
        if addrs != [resolved_ip_by_id[logical_id]]:
            raise LabError(
                "ERR_M8_LAB_ENDPOINT",
                f"$.m8.resolutions.{logical_id} does not match literal endpoint IP",
            )

    return {
        "valid": True,
        "logicalIds": list(ALL_LOGICAL_IDS),
        "serviceCount": len(ALL_LOGICAL_IDS),
        "ports": sorted(seen_ports),
    }


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _stop_pid(pid: int) -> None:
    if not _pid_is_alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return


def _resolve_binary(bin_dir: Path, name: str) -> Path:
    candidates = [bin_dir / f"{name}.exe", bin_dir / name] if os.name == "nt" else [bin_dir / name]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise LabError("ERR_M8_LAB_BINARY_MISSING", f"required service binary not found: {name}")


def _write_daemon_config(
    config_path: Path,
    kind: str,
    logical_id: str,
    host: str,
    port: int,
    cert_path: Path,
    key_path: Path,
    storage_dir: Path,
    extra: dict[str, str] | None = None,
) -> None:
    lines = [
        f"kind={kind}",
        f"logical_id={logical_id}",
        f"bind={host}:{port}",
        f"cert_file={cert_path}",
        f"key_file={key_path}",
        f"storage_dir={storage_dir}",
        f"administration=m8-lab-admin-{logical_id.lower()}",
        f"access=m8-lab-access-{logical_id.lower()}",
        f"failure_domain=m8-lab-fd-{logical_id.lower()}",
        f"key_custody=m8-lab-kc-{logical_id.lower()}",
    ]
    if extra:
        for key, value in extra.items():
            lines.append(f"{key}={value}")
    config_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def start_lab(
    lab_dir: Path,
    bin_dir: Path,
    *,
    with_docker_pg: bool = False,
) -> dict[str, Any]:
    """Start local service binaries with PID tracking; fail closed on missing prereqs."""
    lab_dir = lab_dir.resolve()
    profile_path = lab_dir / "profile.json"
    if not profile_path.is_file():
        raise LabError("ERR_M8_LAB_NOT_INIT", f"profile.json not found in {lab_dir}; run init first")

    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    validate_profile(profile)

    # Check required binaries up front (fail closed before starting anything).
    required_binaries = ("pqvcs-hosted-service",)
    resolved_bins: dict[str, Path] = {
        name: _resolve_binary(bin_dir.resolve(), name) for name in required_binaries
    }

    docker_bin: str | None = None
    if with_docker_pg:
        docker_bin = shutil.which("docker")
        if docker_bin is None:
            raise LabError(
                "ERR_M8_LAB_DOCKER_MISSING",
                "docker executable not found on PATH; cannot start PostgreSQL 16+ container",
            )

    pids_dir = lab_dir / "pids"
    logs_dir = lab_dir / "logs"
    certs_dir = lab_dir / "certs"
    secrets_dir = lab_dir / "secrets"
    data_dir = lab_dir / "data"
    configs_dir = lab_dir / "configs"
    for directory in (pids_dir, logs_dir, data_dir, configs_dir):
        directory.mkdir(parents=True, exist_ok=True)

    started: list[dict[str, Any]] = []
    procs: list[tuple[str, subprocess.Popen[bytes]]] = []

    try:
        if with_docker_pg and docker_bin is not None:
            pg_cfg = json.loads((lab_dir / "postgres-docker.json").read_text(encoding="utf-8"))
            pg_pw = (secrets_dir / pg_cfg["passwordFile"]).read_text(encoding="utf-8").strip()
            env = dict(os.environ)
            env["POSTGRES_PASSWORD"] = pg_pw
            env["POSTGRES_USER"] = pg_cfg["user"]
            env["POSTGRES_DB"] = pg_cfg["database"]
            pg_cmd = [
                docker_bin,
                "run",
                "-d",
                "--rm",
                "--name",
                pg_cfg["containerName"],
                "-p",
                f"{pg_cfg['bindHost']}:{pg_cfg['port']}:5432",
                "-e",
                "POSTGRES_PASSWORD",
                "-e",
                "POSTGRES_USER",
                "-e",
                "POSTGRES_DB",
                "-v",
                f"{certs_dir / pg_cfg['certFile']}:/var/lib/postgresql/server.crt:ro",
                "-v",
                f"{secrets_dir / pg_cfg['keyFile']}:/var/lib/postgresql/server.key:ro",
                pg_cfg["image"],
                "-c",
                "ssl=on",
                "-c",
                "ssl_cert_file=/var/lib/postgresql/server.crt",
                "-c",
                "ssl_key_file=/var/lib/postgresql/server.key",
                "-c",
                "ssl_min_protocol_version=TLSv1.3",
            ]
            result = subprocess.run(pg_cmd, env=env, capture_output=True, text=True, check=False)
            if result.returncode != 0:
                raise LabError(
                    "ERR_M8_LAB_DOCKER_PG",
                    f"failed to start PostgreSQL container (exit {result.returncode})",
                )
            (pids_dir / "docker-pg.name").write_text(pg_cfg["containerName"] + "\n", encoding="utf-8")
            started.append({"logicalId": "STORE-PG-01", "container": pg_cfg["containerName"]})

        # Launch backup-custody, telemetry-server, and 4 witness-operator daemon instances.
        receipt_secret_file = secrets_dir / "backup-receipt.secret"
        if not receipt_secret_file.is_file():
            receipt_secret_file.write_text(secrets.token_urlsafe(32) + "\n", encoding="utf-8")
            _chmod_private(receipt_secret_file)

        launch_specs: list[tuple[str, str, str, str, dict[str, str] | None]] = [
            (
                "BACKUP-CUSTODY-01",
                "backup-custody",
                "backup-custody",
                profile["services"]["backupCustody"]["endpoint"],
                {"backup.receipt_secret_file": str(receipt_secret_file)},
            ),
            (
                "TELEMETRY-01",
                "telemetry-server",
                "telemetry",
                profile["services"]["telemetry"]["endpoint"],
                None,
            ),
        ]
        for witness in profile["services"]["witnessOperators"]:
            launch_specs.append(
                (witness["logicalId"], "witness-operator", "witness", witness["endpoint"], None)
            )

        daemon_bin = str(resolved_bins["pqvcs-hosted-service"])
        for logical_id, daemon_subcommand, daemon_kind, endpoint, extra in launch_specs:
            parsed = urlparse(endpoint)
            host = (parsed.hostname or "127.0.0.1").strip("[]")
            port = parsed.port
            assert port is not None
            slug = logical_id.lower()
            cfg_path = configs_dir / f"{slug}.cfg"
            svc_data = data_dir / slug
            svc_data.mkdir(parents=True, exist_ok=True)
            _write_daemon_config(
                cfg_path,
                daemon_kind,
                logical_id,
                host,
                port,
                certs_dir / f"{slug}.crt.pem",
                secrets_dir / f"{slug}.key.pem",
                svc_data,
                extra=extra,
            )
            log_path = logs_dir / f"{slug}.log"
            with log_path.open("ab") as log_handle:
                proc = subprocess.Popen(
                    [daemon_bin, "daemon", daemon_subcommand, "--config", str(cfg_path)],
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                )
            (pids_dir / f"{slug}.pid").write_text(f"{proc.pid}\n", encoding="utf-8")
            procs.append((logical_id, proc))
            started.append({"logicalId": logical_id, "pid": proc.pid, "log": str(log_path)})
    except Exception:
        for _, proc in procs:
            try:
                proc.terminate()
            except OSError:
                pass
        raise

    return {"labDir": str(lab_dir), "started": started}


def stop_lab(lab_dir: Path) -> dict[str, Any]:
    """Stop tracked local service PIDs and optional Docker PostgreSQL container."""
    lab_dir = lab_dir.resolve()
    pids_dir = lab_dir / "pids"
    stopped: list[dict[str, Any]] = []
    if not pids_dir.is_dir():
        return {"labDir": str(lab_dir), "stopped": stopped}

    for pid_file in sorted(pids_dir.glob("*.pid")):
        raw = pid_file.read_text(encoding="utf-8").strip()
        try:
            pid = int(raw)
        except ValueError:
            pid_file.unlink(missing_ok=True)
            continue
        was_alive = _pid_is_alive(pid)
        if was_alive:
            _stop_pid(pid)
        pid_file.unlink(missing_ok=True)
        stopped.append({"service": pid_file.stem, "pid": pid, "wasAlive": was_alive})

    docker_marker = pids_dir / "docker-pg.name"
    if docker_marker.is_file():
        container = docker_marker.read_text(encoding="utf-8").strip()
        docker_bin = shutil.which("docker")
        if docker_bin and container:
            subprocess.run(
                [docker_bin, "stop", container],
                capture_output=True,
                text=True,
                check=False,
            )
            stopped.append({"service": "STORE-PG-01", "container": container})
        docker_marker.unlink(missing_ok=True)

    return {"labDir": str(lab_dir), "stopped": stopped}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="m8_lab.py",
        description="Disposable W3 topology starter and ORD_M7_TEST_PROFILE generator.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate ephemeral TLS 1.3 certs and profile.json")
    p_init.add_argument("--lab-dir", type=Path, default=default_lab_dir())
    p_init.add_argument("--host", default="127.0.0.1")
    p_init.add_argument("--base-port", type=int, default=None)
    p_init.add_argument("--repo-root", type=Path, default=None)
    p_init.add_argument("--authorization-ref", default="local-lab-disposable-w3")
    p_init.add_argument("--pg-image", default=DEFAULT_PG_IMAGE)

    p_val = sub.add_parser("validate", help="Validate ORD_M7_TEST_PROFILE JSON")
    p_val.add_argument("profile", type=Path)

    p_up = sub.add_parser("up", help="Start local service binaries with PID tracking")
    p_up.add_argument("--lab-dir", type=Path, default=default_lab_dir())
    p_up.add_argument("--bin-dir", type=Path, required=True)
    p_up.add_argument("--with-docker-pg", action="store_true")

    p_down = sub.add_parser("down", help="Stop tracked service processes")
    p_down.add_argument("--lab-dir", type=Path, default=default_lab_dir())

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            result = init_lab(
                args.lab_dir,
                host=args.host,
                base_port=args.base_port,
                repo_root=args.repo_root,
                authorization_ref=args.authorization_ref,
                pg_image=args.pg_image,
            )
        elif args.command == "validate":
            data = json.loads(args.profile.read_text(encoding="utf-8"))
            result = validate_profile(data)
        elif args.command == "up":
            result = start_lab(
                args.lab_dir,
                args.bin_dir,
                with_docker_pg=args.with_docker_pg,
            )
        elif args.command == "down":
            result = stop_lab(args.lab_dir)
        else:
            raise LabError("ERR_M8_LAB_ARGS", f"unknown command: {args.command}")
    except LabError as exc:
        print(json.dumps({"ok": False, "code": exc.code, "error": exc.message}), file=sys.stderr)
        return 1
    except OSError as exc:
        print(json.dumps({"ok": False, "code": "ERR_M8_LAB_IO", "error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps({"ok": True, **result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
