#!/usr/bin/env python3
"""Run the opt-in M8 STORE-003/006 live PostgreSQL rollback prequalification.

The harness creates a dedicated two-instance synchronous PostgreSQL cluster
with a unique rootless podman network, containers and volumes. It never pulls
an image, never uses shared services, passes credentials only through process
environment, runs Cargo with one build job, preserves redacted evidence, and
removes exactly the unique resources it created.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PG_IMAGE = "docker.io/library/postgres:16-alpine"
TEST_ENV_CONNECTION = "PQVCS_M8_LIVE_PG_CONNECTION"
TEST_ENV_ROOT_CERT = "PQVCS_M8_LIVE_PG_ROOT_CERT"
TEST_ENV_EVIDENCE = "PQVCS_M8_LIVE_PG_EVIDENCE"
TEST_ENV_RUN_ID = "PQVCS_M8_LIVE_PG_RUN_ID"
TEST_ENV_REVISION = "PQVCS_M8_LIVE_PG_SOURCE_REVISION"


def run(cmd, *, env=None):
    return subprocess.run(
        cmd,
        cwd=REPO,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def checked(result, message):
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "")[-1200:]
        raise RuntimeError(f"{message}: exit {result.returncode}: {detail}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def write_private(path: Path, data: str) -> None:
    path.write_text(data, encoding="utf-8")
    path.chmod(0o600)


def sha384_file(path: Path) -> str:
    digest = hashlib.sha384()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return "sha384:" + digest.hexdigest()


def generate_pg_tls(root: Path, openssl: str) -> None:
    fixture = root / "pg-server"
    fixture.mkdir(parents=True, exist_ok=True)
    ca_key = root / "pg-ca.key"
    ca_cert = fixture / "server-ca.crt"
    server_key = fixture / "server.key"
    server_csr = root / "pg-server.csr"
    server_cert = fixture / "server.crt"
    ext = root / "pg-server-ext.cnf"
    ext.write_text(
        "subjectAltName=DNS:localhost,DNS:primary,IP:127.0.0.1\n"
        "extendedKeyUsage=serverAuth\n"
        "keyUsage=digitalSignature,keyEncipherment\n",
        encoding="utf-8",
    )
    commands = [
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=ord-m8-rollback-prequal-ca",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "2",
            "-sha384",
        ],
        [
            openssl,
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            str(server_key),
            "-out",
            str(server_csr),
            "-sha384",
        ],
        [
            openssl,
            "x509",
            "-req",
            "-in",
            str(server_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-set_serial",
            "2",
            "-out",
            str(server_cert),
            "-days",
            "2",
            "-sha384",
            "-extfile",
            str(ext),
        ],
    ]
    for cmd in commands:
        checked(run(cmd), "generate disposable PostgreSQL TLS fixture")
    ca_key.chmod(0o600)
    server_key.chmod(0o600)
    ca_cert.chmod(0o644)
    server_cert.chmod(0o644)
    server_csr.unlink(missing_ok=True)
    ext.unlink(missing_ok=True)


def wait_for_pg(podman: str, name: str, timeout: float = 300.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        probe = run(
            [
                podman,
                "exec",
                name,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-p",
                "5432",
                "-U",
                "m8accept",
                "-d",
                "m8accept",
            ]
        )
        if probe.returncode == 0:
            return True
        time.sleep(0.2)
    return False


def wait_for_primary_entrypoint(podman: str, name: str, timeout: float = 480.0) -> bool:
    needle = "PostgreSQL init process complete; ready for start up"
    deadline = time.time() + timeout
    while time.time() < deadline:
        logs = run([podman, "logs", name])
        if needle in ((logs.stdout or "") + (logs.stderr or "")):
            return wait_for_pg(podman, name, timeout=30.0)
        time.sleep(0.25)
    return False


def wait_for_sync_replica(podman: str, primary: str, timeout: float = 120.0) -> bool:
    sql = (
        "SELECT count(*) FROM pg_stat_replication WHERE application_name='standby' "
        "AND state='streaming' AND sync_state IN ('sync','quorum')"
    )
    deadline = time.time() + timeout
    while time.time() < deadline:
        probe = run(
            [
                podman,
                "exec",
                primary,
                "psql",
                "-U",
                "m8accept",
                "-d",
                "m8accept",
                "-Atc",
                sql,
            ]
        )
        if probe.returncode == 0 and probe.stdout.strip() == "1":
            return True
        time.sleep(0.25)
    return False


def podman_run_detached(podman: str, args: list[str], env: dict[str, str]) -> str:
    result = run([podman, "run", "-d", "--pull=never", *args], env=env)
    checked(result, "start disposable PostgreSQL container")
    return result.stdout.strip()


def cleanup_cluster(podman: str, names: dict[str, object], root: Path) -> list[dict[str, str]]:
    actions: list[dict[str, str]] = []
    for key, log_name in (("primary", "postgres-primary.log"), ("standby", "postgres-standby.log")):
        container = names.get(key)
        if isinstance(container, str) and container:
            logs = run([podman, "logs", container])
            (root / log_name).write_text(
                (logs.stdout or "") + (logs.stderr or ""), encoding="utf-8"
            )
            stop = run([podman, "stop", "-t", "5", container])
            remove = run([podman, "rm", "-f", container])
            actions.append(
                {
                    "resource": container,
                    "kind": "container",
                    "stopExit": str(stop.returncode),
                    "removeExit": str(remove.returncode),
                }
            )
    for key in ("primary_volume", "standby_volume"):
        volume = names.get(key)
        if isinstance(volume, str) and volume:
            remove = run([podman, "volume", "rm", "-f", volume])
            actions.append(
                {"resource": volume, "kind": "volume", "removeExit": str(remove.returncode)}
            )
    network = names.get("network")
    if isinstance(network, str) and network:
        remove = run([podman, "network", "rm", network])
        actions.append({"resource": network, "kind": "network", "removeExit": str(remove.returncode)})
    return actions


def start_cluster(
    root: Path,
    podman: str,
    image: str,
    prefix: str,
    password: str,
    port: int,
) -> dict[str, object]:
    fixture = root / "pg-server"
    network = f"{prefix}-net"
    primary = f"{prefix}-primary"
    standby = f"{prefix}-standby"
    primary_volume = f"{prefix}-primary-data"
    standby_volume = f"{prefix}-standby-data"
    names: dict[str, object] = {
        "network": network,
        "primary": primary,
        "standby": standby,
        "primary_volume": primary_volume,
        "standby_volume": standby_volume,
        "port": port,
        "root_certificate": str(fixture / "server-ca.crt"),
    }

    for container in (primary, standby):
        exists = run([podman, "container", "exists", container])
        if exists.returncode == 0:
            raise RuntimeError(f"refusing to reuse existing container name {container}")

    checked(run([podman, "network", "create", network]), "create disposable PostgreSQL network")
    try:
        for volume in (primary_volume, standby_volume):
            checked(run([podman, "volume", "create", volume]), "create disposable PostgreSQL volume")

        pg_env = dict(os.environ)
        pg_env.update(
            {
                "POSTGRES_PASSWORD": password,
                "POSTGRES_USER": "m8accept",
                "POSTGRES_DB": "m8accept",
            }
        )
        primary_command = (
            "cp /pgfixture/server.crt /var/lib/postgresql/server.crt && "
            "cp /pgfixture/server.key /var/lib/postgresql/server.key && "
            "chown postgres:postgres /var/lib/postgresql/server.crt /var/lib/postgresql/server.key && "
            "chmod 0644 /var/lib/postgresql/server.crt && chmod 0600 /var/lib/postgresql/server.key && "
            "exec docker-entrypoint.sh postgres "
            "-c ssl=on "
            "-c ssl_cert_file=/var/lib/postgresql/server.crt "
            "-c ssl_key_file=/var/lib/postgresql/server.key "
            "-c ssl_min_protocol_version=TLSv1.3 "
            "-c wal_level=replica "
            "-c max_wal_senders=4 "
            "-c max_replication_slots=4"
        )
        podman_run_detached(
            podman,
            [
                "--name",
                primary,
                "--network",
                network,
                "--network-alias",
                "primary",
                "-p",
                f"127.0.0.1:{port}:5432",
                "-e",
                "POSTGRES_PASSWORD",
                "-e",
                "POSTGRES_USER",
                "-e",
                "POSTGRES_DB",
                "-v",
                f"{fixture}:/pgfixture:ro",
                "-v",
                f"{primary_volume}:/var/lib/postgresql/data",
                "--entrypoint",
                "/bin/sh",
                image,
                "-c",
                primary_command,
            ],
            pg_env,
        )
        if not wait_for_primary_entrypoint(podman, primary):
            raise RuntimeError("disposable PostgreSQL primary did not become ready")

        hba = run(
            [
                podman,
                "exec",
                primary,
                "/bin/sh",
                "-c",
                "printf '%s\\n' 'host replication m8accept all scram-sha-256' >> /var/lib/postgresql/data/pg_hba.conf",
            ]
        )
        checked(hba, "configure disposable replication authentication")
        reload_result = run(
            [
                podman,
                "exec",
                primary,
                "psql",
                "-U",
                "m8accept",
                "-d",
                "m8accept",
                "-Atc",
                "SELECT pg_reload_conf()",
            ]
        )
        if reload_result.returncode != 0 or reload_result.stdout.strip() != "t":
            raise RuntimeError("failed to reload replication authentication configuration")

        replication_conninfo = (
            "host=primary port=5432 user=m8accept application_name=standby "
            "sslmode=verify-full sslrootcert=/tmp/server-ca.crt"
        )
        backup_command = (
            "cp /pgfixture/server-ca.crt /tmp/server-ca.crt && chmod 0644 /tmp/server-ca.crt && "
            f"pg_basebackup -d \"{replication_conninfo}\" "
            "-D /var/lib/postgresql/data -X stream -v -P -C -S standby_slot && "
            "cp /tmp/server-ca.crt /var/lib/postgresql/data/server-ca.crt && "
            "touch /var/lib/postgresql/data/standby.signal && "
            "printf '%s\\n' \"primary_conninfo = 'host=primary port=5432 user=m8accept password=$PGPASSWORD application_name=standby sslmode=verify-full sslrootcert=/var/lib/postgresql/data/server-ca.crt'\" >> /var/lib/postgresql/data/postgresql.auto.conf && "
            "printf '%s\\n' \"primary_slot_name = 'standby_slot'\" >> /var/lib/postgresql/data/postgresql.auto.conf && "
            "chown -R postgres:postgres /var/lib/postgresql/data && "
            "chmod 0700 /var/lib/postgresql/data && chmod 0600 /var/lib/postgresql/data/server-ca.crt"
        )
        backup_env = dict(os.environ)
        backup_env["PGPASSWORD"] = password
        backup = run(
            [
                podman,
                "run",
                "--rm",
                "--pull=never",
                "--network",
                network,
                "-e",
                "PGPASSWORD",
                "-v",
                f"{fixture}:/pgfixture:ro",
                "-v",
                f"{standby_volume}:/var/lib/postgresql/data",
                "--entrypoint",
                "/bin/sh",
                image,
                "-c",
                backup_command,
            ],
            env=backup_env,
        )
        (root / "pg-basebackup.stdout").write_text(backup.stdout or "", encoding="utf-8")
        (root / "pg-basebackup.stderr").write_text(backup.stderr or "", encoding="utf-8")
        if backup.returncode != 0:
            raise RuntimeError(
                f"pg_basebackup failed with exit {backup.returncode}; see pg-basebackup.stderr"
            )

        podman_run_detached(
            podman,
            [
                "--name",
                standby,
                "--network",
                network,
                "--network-alias",
                "standby",
                "-v",
                f"{standby_volume}:/var/lib/postgresql/data",
                image,
                "postgres",
                "-c",
                "hot_standby=on",
            ],
            dict(os.environ),
        )
        if not wait_for_pg(podman, standby):
            raise RuntimeError("disposable PostgreSQL standby did not become ready")

        alter = run(
            [
                podman,
                "exec",
                primary,
                "psql",
                "-U",
                "m8accept",
                "-d",
                "m8accept",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                "ALTER SYSTEM SET synchronous_standby_names='standby'",
            ]
        )
        checked(alter, "configure synchronous standby")
        sync_reload = run(
            [
                podman,
                "exec",
                primary,
                "psql",
                "-U",
                "m8accept",
                "-d",
                "m8accept",
                "-Atc",
                "SELECT pg_reload_conf()",
            ]
        )
        if sync_reload.returncode != 0 or sync_reload.stdout.strip() != "t":
            raise RuntimeError("failed to reload synchronous replication configuration")
        if not wait_for_sync_replica(podman, primary):
            raise RuntimeError("standby did not reach streaming sync/quorum replication")
        return names
    except Exception:
        cleanup_cluster(podman, names, root)
        raise


def sanitize_private_material(root: Path) -> list[str]:
    removed: list[str] = []
    for relative in (
        "pg-password",
        "pg-ca.key",
        "pg-server/server.key",
    ):
        path = root / relative
        if path.exists():
            path.unlink()
            removed.append(relative)
    return removed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-dir", type=Path, default=None)
    parser.add_argument("--pg-image", default=PG_IMAGE)
    args = parser.parse_args()

    root = (
        args.lab_dir
        if args.lab_dir is not None
        else Path(tempfile.gettempdir()) / f"ord-m8-rb2-{os.getpid()}-{secrets.token_hex(3)}"
    ).resolve()
    if root.exists() and any(root.iterdir()):
        print(f"lab directory is not empty: {root}", file=sys.stderr)
        return 2
    root.mkdir(parents=True, exist_ok=True)

    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    head = run(["git", "rev-parse", "HEAD"])
    source_revision = head.stdout.strip() if head.returncode == 0 else "unknown"
    summary: dict[str, object] = {
        "schema": "pqvcs/m8-store-rollback-prequal-runner/v1",
        "startedUtc": started,
        "sourceRevision": source_revision,
        "labDir": str(root),
        "cargoBuildJobs": "1",
        "imagePullPolicy": "never",
        "commands": [],
        "evidence": {},
        "cleanup": [],
    }

    names: dict[str, object] = {}
    test_rc: int | None = None
    try:
        podman = shutil.which("podman")
        openssl = shutil.which("openssl")
        if podman is None or openssl is None:
            raise RuntimeError("podman and openssl are required")
        image = run([podman, "image", "inspect", args.pg_image])
        if image.returncode != 0:
            raise RuntimeError(
                f"required cached PostgreSQL image is absent and pulling is prohibited: {args.pg_image}"
            )
        image_id = run([podman, "image", "inspect", "--format", "{{.Id}}", args.pg_image])
        summary["image"] = {
            "reference": args.pg_image,
            "id": image_id.stdout.strip() if image_id.returncode == 0 else "unknown",
        }
        summary["commands"].append(
            {"argv": ["podman", "image", "inspect", args.pg_image], "exit": image.returncode}
        )

        generate_pg_tls(root, openssl)
        password = secrets.token_urlsafe(32)
        write_private(root / "pg-password", password + "\n")
        port = free_port()
        prefix = f"ord-m8-rb2-{os.getpid()}-{secrets.token_hex(3)}"
        names = start_cluster(root, podman, args.pg_image, prefix, password, port)
        summary["resources"] = {
            key: value
            for key, value in names.items()
            if key in {"network", "primary", "standby", "primary_volume", "standby_volume", "port"}
        }
        summary["rootCertificateSha384"] = sha384_file(root / "pg-server" / "server-ca.crt")

        replication = run(
            [
                podman,
                "exec",
                str(names["primary"]),
                "psql",
                "-U",
                "m8accept",
                "-d",
                "m8accept",
                "-Atc",
                "SELECT application_name,state,sync_state FROM pg_stat_replication ORDER BY application_name",
            ]
        )
        (root / "replication-status.txt").write_text(
            (replication.stdout or "") + (replication.stderr or ""), encoding="utf-8"
        )
        summary["commands"].append(
            {
                "argv": ["podman", "exec", str(names["primary"]), "psql", "-U", "m8accept", "-d", "m8accept", "-Atc", "<pg_stat_replication query>"],
                "exit": replication.returncode,
            }
        )
        if replication.returncode != 0:
            raise RuntimeError("could not reread replication status")

        evidence_path = root / "store-003-006-db-evidence.json"
        test_env = dict(os.environ)
        test_env.update(
            {
                "CARGO_BUILD_JOBS": "1",
                "LC_ALL": "C",
                "TMPDIR": "/tmp/ord",
                TEST_ENV_CONNECTION: (
                    f"host=127.0.0.1 port={port} user=m8accept password={password} dbname=m8accept"
                ),
                TEST_ENV_ROOT_CERT: str(root / "pg-server" / "server-ca.crt"),
                TEST_ENV_EVIDENCE: str(evidence_path),
                TEST_ENV_RUN_ID: prefix,
                TEST_ENV_REVISION: source_revision,
            }
        )
        Path("/tmp/ord").mkdir(parents=True, exist_ok=True)
        test_cmd = [
            "cargo",
            "test",
            "--locked",
            "-p",
            "pqvcs-hosted-store",
            "--features",
            "postgres",
            "--test",
            "m8_transaction_live_postgres",
            "--",
            "--ignored",
            "--test-threads=1",
        ]
        test = subprocess.run(
            test_cmd,
            cwd=REPO,
            env=test_env,
            text=True,
            capture_output=True,
            check=False,
        )
        test_rc = test.returncode
        (root / "cargo-test.stdout").write_text(test.stdout or "", encoding="utf-8")
        (root / "cargo-test.stderr").write_text(test.stderr or "", encoding="utf-8")
        summary["commands"].append(
            {
                "argv": test_cmd,
                "env": [
                    "CARGO_BUILD_JOBS=1",
                    TEST_ENV_CONNECTION + "=<redacted>",
                    TEST_ENV_ROOT_CERT + "=<lab>/pg-server/server-ca.crt",
                    TEST_ENV_EVIDENCE + "=<lab>/store-003-006-db-evidence.json",
                    TEST_ENV_RUN_ID + "=" + prefix,
                    TEST_ENV_REVISION + "=" + source_revision,
                ],
                "exit": test.returncode,
            }
        )
        summary["evidence"] = {
            "databaseRows": str(evidence_path),
            "cargoStdout": str(root / "cargo-test.stdout"),
            "cargoStderr": str(root / "cargo-test.stderr"),
            "replicationStatus": str(root / "replication-status.txt"),
            "primaryLog": str(root / "postgres-primary.log"),
            "standbyLog": str(root / "postgres-standby.log"),
            "basebackupStderr": str(root / "pg-basebackup.stderr"),
        }
        if test.returncode != 0:
            raise RuntimeError(f"live PostgreSQL test failed with exit {test.returncode}")
        if not evidence_path.is_file():
            raise RuntimeError("live PostgreSQL test did not write database evidence JSON")
        summary["testExit"] = test.returncode
        summary["result"] = "PASS"
        return_code = 0
    except Exception as error:
        summary["result"] = "ERROR"
        summary["error"] = str(error)
        return_code = 2 if test_rc is None else test_rc or 2
    finally:
        if names:
            try:
                summary["cleanup"] = cleanup_cluster(str(shutil.which("podman")), names, root)
            except Exception as cleanup_error:  # pragma: no cover - diagnostic preservation
                summary["cleanupError"] = str(cleanup_error)
        summary["privateMaterialRemoved"] = sanitize_private_material(root)
        summary["finishedUtc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        (root / "runner-summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(json.dumps({"result": summary.get("result"), "labDir": str(root), "summary": str(root / "runner-summary.json")}, sort_keys=True))
    return return_code


if __name__ == "__main__":
    sys.exit(main())
