#!/usr/bin/env python3
"""Generate a Cargo.lock-bound precomputed build-graph bundle for CI test shards.

Runs while the build job's Cargo registry cache is warm so downstream prebuilt
test shards can execute AT-C20 firewall tests without restoring ~/.cargo/registry.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import threading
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

MAX_WORKERS = 1 + sum(len(scope_packages) for _, scope_packages in TREE_SCOPES.values())
_STDERR_LOCK = threading.Lock()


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
        with _STDERR_LOCK:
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


def parse_tree_features(stdout: str) -> list[str]:
    return sorted({line.strip() for line in stdout.splitlines() if line.strip()})


def generate_bundle(repo_root: Path, cargo_args: list[str]) -> dict[str, object]:
    lock_path = repo_root / "Cargo.lock"
    lock_bytes = lock_path.read_bytes()
    cargo_lock_sha256 = hashlib.sha256(lock_bytes).hexdigest()

    tree_specs: list[tuple[str, str, list[str]]] = []
    for scope_name, (scope_args, scope_packages) in TREE_SCOPES.items():
        for package in scope_packages:
            tree_specs.append(
                (
                    scope_name,
                    package,
                    [
                        "tree",
                        "--locked",
                        "--offline",
                        *scope_args,
                        "-i",
                        package,
                        "-e",
                        "features",
                        "--depth",
                        "0",
                        "-f",
                        "{f}",
                    ],
                )
            )

    max_workers = min(MAX_WORKERS, 1 + len(tree_specs))
    first_error: CargoCommandError | None = None
    metadata_json = ""
    raw_tree_outputs: dict[tuple[str, str], str] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        metadata_future = executor.submit(
            run_cargo,
            repo_root,
            cargo_args,
            ["metadata", "--format-version", "1", "--locked", "--all-features", "--offline"],
        )
        tree_futures: dict[tuple[str, str], concurrent.futures.Future[str]] = {
            (scope_name, package): executor.submit(
                run_cargo,
                repo_root,
                cargo_args,
                cmd_args,
            )
            for scope_name, package, cmd_args in tree_specs
        }
        all_futures = [metadata_future, *tree_futures.values()]
        try:
            metadata_json = metadata_future.result()
            for scope_name, (_, scope_packages) in TREE_SCOPES.items():
                for package in scope_packages:
                    raw_tree_outputs[(scope_name, package)] = tree_futures[
                        (scope_name, package)
                    ].result()
        except CargoCommandError as exc:
            first_error = exc
            for fut in all_futures:
                fut.cancel()

    if first_error is not None:
        sys.stderr.write(str(first_error))
        raise SystemExit(first_error.returncode)

    parsed_meta = json.loads(metadata_json)
    workspace_root = parsed_meta.get("workspace_root")
    if not isinstance(workspace_root, str) or not workspace_root:
        raise ValueError("cargo metadata output is missing a non-empty workspace_root")

    tree_features: dict[str, dict[str, list[str]]] = {}
    for scope_name, (_, scope_packages) in TREE_SCOPES.items():
        scope_map: dict[str, list[str]] = {}
        for package in scope_packages:
            scope_map[package] = parse_tree_features(raw_tree_outputs[(scope_name, package)])
        tree_features[scope_name] = scope_map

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
