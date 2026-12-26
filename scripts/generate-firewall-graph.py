#!/usr/bin/env python3
"""Generate a Cargo.lock-bound precomputed build-graph bundle for CI test shards.

Runs while the build job's Cargo registry cache is warm so downstream prebuilt
test shards can execute AT-C20 firewall tests without restoring ~/.cargo/registry.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

SCHEMA_VERSION = "1"

TREE_SCOPES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "workspace": (
        ("--workspace",),
        ("syn@3.0.10", "rand@0.10.4", "pqvcs-wire", "pqvcs-wire-proofs", "rustix@1.1.6"),
    ),
    "workspace-no-build": (
        ("--workspace", "-e", "no-build"),
        ("libc@0.2.191",),
    ),
    "interim-clippy": (
        (
            "-p",
            "pqvcs-kernel",
            "-p",
            "pqvcs-sign",
            "-p",
            "pqvcs-keystore",
            "--no-default-features",
            "-e",
            "no-build",
        ),
        ("libc@0.2.191",),
    ),
    "interim": (
        (
            "-p",
            "pqvcs-kernel-primitives",
            "-p",
            "pqvcs-kernel",
            "-p",
            "pqvcs-sign",
            "-p",
            "pqvcs-cli-core",
            "-p",
            "pqvcs-cli-wc",
            "-p",
            "pqvcs-cli-git",
            "-p",
            "pqvcs-cli",
            "-p",
            "pqvcs-keystore",
            "--no-default-features",
        ),
        ("syn@3.0.10", "rand@0.10.4", "pqvcs-wire", "pqvcs-wire-proofs", "rustix@1.1.6"),
    ),
    "pqvcs-kernel": (
        ("-p", "pqvcs-kernel"),
        ("syn@3.0.10", "rustix@1.1.6"),
    ),
    "pqvcs-cli": (
        ("-p", "pqvcs-cli"),
        ("syn@3.0.10", "rustix@1.1.6"),
    ),
    "pqvcs-cli-no-dev": (
        ("-p", "pqvcs-cli", "-e", "no-dev"),
        ("syn@3.0.10", "rustix@1.1.6"),
    ),
    "pqvcs-hosted-service": (
        ("-p", "pqvcs-hosted-service"),
        ("rustix@1.1.6",),
    ),
}

# Packages gated by #[cfg(unix)] in workspace dependencies and AT-C20 assertions;
# on Windows they are absent from the resolved cargo tree graph and resolve to [].
UNIX_ONLY_PACKAGES: frozenset[str] = frozenset({"libc@0.2.191", "rustix@1.1.6"})


class CargoCommandError(RuntimeError):
    """Structured error raised when a Cargo subprocess exits non-zero."""

    def __init__(self, cmd: list[str], returncode: int, stderr: str) -> None:
        self.cmd = list(cmd)
        self.returncode = returncode or 1
        self.stderr = stderr
        super().__init__(
            f"generate-firewall-graph: command failed ({self.returncode}): {' '.join(self.cmd)}\n"
            f"{self.stderr}\n"
        )


def run_cargo(
    repo_root: Path,
    cargo_args: list[str],
    cmd_args: list[str],
    *,
    allow_online_fallback: bool = True,
) -> str:
    cmd = ["cargo", *cmd_args[:1], *cargo_args, *cmd_args[1:]]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode == 0:
        return proc.stdout

    if allow_online_fallback and "--offline" in cmd_args:
        online_args = [arg for arg in cmd_args if arg != "--offline"]
        online_cmd = ["cargo", *online_args[:1], *cargo_args, *online_args[1:]]
        sys.stderr.write(
            f"generate-firewall-graph: offline command failed ({proc.returncode}); "
            f"retrying locked online: {' '.join(online_cmd)}\n"
        )
        retry = subprocess.run(
            online_cmd,
            cwd=repo_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            check=False,
        )
        if retry.returncode == 0:
            return retry.stdout
        raise CargoCommandError(online_cmd, retry.returncode, retry.stderr)

    raise CargoCommandError(cmd, proc.returncode, proc.stderr)


def parse_scope_tree_features(
    scope_name: str,
    scope_packages: tuple[str, ...],
    stdout: str,
    *,
    optional_packages: frozenset[str] | set[str] = frozenset(),
) -> dict[str, list[str]]:
    parsed_specs: list[tuple[str, str, str | None]] = []
    for spec in scope_packages:
        if "@" in spec:
            want_name, want_version = spec.split("@", 1)
        else:
            want_name, want_version = spec, None
        parsed_specs.append((spec, want_name, want_version))

    features_by_spec: dict[str, set[str]] = {spec: set() for spec in scope_packages}
    matched_counts: dict[str, int] = {spec: 0 for spec in scope_packages}

    for line in stdout.splitlines():
        if "\t" not in line:
            continue
        raw_pkg, raw_features = line.split("\t", 1)
        pkg_tokens = raw_pkg.strip().split()
        if not pkg_tokens:
            continue
        pkg_name = pkg_tokens[0]
        pkg_version = (
            pkg_tokens[1][1:]
            if len(pkg_tokens) >= 2 and pkg_tokens[1].startswith("v")
            else ""
        )

        cleaned_features = raw_features.strip()
        if cleaned_features.endswith("(*)"):
            cleaned_features = cleaned_features[:-3].strip()

        for spec, want_name, want_version in parsed_specs:
            if pkg_name == want_name and (
                want_version is None or pkg_version == want_version
            ):
                matched_counts[spec] += 1
                if cleaned_features:
                    features_by_spec[spec].add(cleaned_features)

    missing = [
        spec
        for spec in scope_packages
        if matched_counts[spec] == 0 and spec not in optional_packages
    ]
    if missing:
        raise ValueError(
            f"generate-firewall-graph: scope '{scope_name}' matched zero nodes for package(s): "
            f"{', '.join(missing)}"
        )

    return {spec: sorted(features_by_spec[spec]) for spec in scope_packages}


def generate_bundle(repo_root: Path, cargo_args: list[str]) -> dict[str, object]:
    lock_path = repo_root / "Cargo.lock"
    lock_bytes = lock_path.read_bytes()
    cargo_lock_sha256 = hashlib.sha256(lock_bytes).hexdigest()

    try:
        metadata_json = run_cargo(
            repo_root,
            cargo_args,
            ["metadata", "--format-version", "1", "--locked", "--all-features", "--offline"],
        )
    except CargoCommandError as exc:
        sys.stderr.write(str(exc))
        raise SystemExit(exc.returncode) from exc

    parsed_meta = json.loads(metadata_json)
    workspace_root = parsed_meta.get("workspace_root")
    if not isinstance(workspace_root, str) or not workspace_root:
        raise ValueError("cargo metadata output is missing a non-empty workspace_root")

    optional_packages = UNIX_ONLY_PACKAGES if os.name == "nt" else frozenset()
    tree_features: dict[str, dict[str, list[str]]] = {}
    for scope_name, (scope_args, scope_packages) in TREE_SCOPES.items():
        cmd_args = [
            "tree",
            "--locked",
            "--offline",
            *scope_args,
            "--prefix",
            "none",
            "-f",
            "{p}\t{f}",
        ]
        try:
            stdout = run_cargo(repo_root, cargo_args, cmd_args)
        except CargoCommandError as exc:
            sys.stderr.write(str(exc))
            raise SystemExit(exc.returncode) from exc
        tree_features[scope_name] = parse_scope_tree_features(
            scope_name,
            scope_packages,
            stdout,
            optional_packages=optional_packages,
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "cargo_lock_sha256": cargo_lock_sha256,
        "workspace_root": workspace_root,
        "metadata_json": metadata_json,
        "tree_features": tree_features,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Destination path for the precomputed firewall graph JSON bundle.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root containing Cargo.lock (defaults to workspace root).",
    )
    parser.add_argument(
        "--cargo-arg",
        action="append",
        default=[],
        help="Additional argument passed to cargo metadata/tree (repeatable, e.g. --config).",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    out_path = args.output.resolve()

    bundle = generate_bundle(repo_root, list(args.cargo_arg))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f"{out_path.name}.tmp.{os.getpid()}")
    try:
        tmp_path.write_text(
            json.dumps(bundle, separators=(",", ":")) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        os.replace(tmp_path, out_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
