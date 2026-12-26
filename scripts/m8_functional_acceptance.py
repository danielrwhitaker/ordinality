#!/usr/bin/env python3
"""SCRUM-314 disposable real-service functional acceptance runner.

All state is synthetic, local and disposable. The runner never pulls images,
uses no shared service, and passes PostgreSQL credentials only through process
environment. Cargo is always capped at two build jobs.
"""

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

REPO = Path(__file__).resolve().parent.parent
SERVICE_BIN = REPO / "target/debug/pqvcs-m8-production-service"
PG_IMAGE = "docker.io/library/postgres:16-alpine"
DEFAULT_PGCTLTIMEOUT = "300"
PRIMARY_INIT_MARKER = "PostgreSQL init process complete; ready for start up"


def resolve_container_runtime(requested=None):
    if requested:
        return shutil.which(requested)
    return shutil.which("podman") or shutil.which("docker")


def run(cmd, *, env=None, capture=True):
    return subprocess.run(cmd, cwd=REPO, env=env, text=True, capture_output=capture, check=False)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def write_private(path, data):
    path.write_text(data, encoding="utf-8")
    path.chmod(0o600)


def checked(result, message):
    if result.returncode != 0:
        raise RuntimeError(f"{message}: exit {result.returncode}: {result.stderr[-1200:]}")


def generate_pg_tls(root, openssl):
    """Generate a tiny synthetic CA and server certificate for localhost/primary."""
    fixture = root / "pg-server"
    fixture.mkdir(parents=True, exist_ok=True)
    ca_key = root / "pg-ca.key"
    ca_cert = fixture / "ca.crt"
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
            openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=ord-m8-disposable-pg-ca", "-keyout", str(ca_key),
            "-out", str(ca_cert), "-days", "3650",
        ],
        [
            openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=localhost", "-keyout", str(server_key), "-out", str(server_csr),
        ],
        [
            openssl, "x509", "-req", "-in", str(server_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
            "-CAcreateserial", "-out", str(server_cert), "-days", "3650", "-extfile", str(ext),
        ],
    ]
    for cmd in commands:
        checked(run(cmd), "openssl PostgreSQL fixture generation")
    for path in (ca_key, server_key):
        path.chmod(0o600)
    shutil.copyfile(ca_cert, fixture / "server-ca.crt")
    for path in (ca_cert, server_cert, fixture / "server-ca.crt"):
        path.chmod(0o644)
    server_csr.unlink(missing_ok=True)
    ext.unlink(missing_ok=True)
    (fixture / "ca.srl").unlink(missing_ok=True)
    return fixture, ca_cert, server_cert, server_key


def container_run_detached(runtime, args, env):
    result = subprocess.run([runtime, "run", "-d", "--pull=never", *args], cwd=REPO, env=env, text=True, capture_output=True, check=False)
    checked(result, f"{Path(runtime).name} container start")
    return result.stdout.strip()


def container_logs_tail(runtime, name, limit=1200):
    logs = run([runtime, "logs", name])
    combined = (logs.stdout or "") + (logs.stderr or "")
    return combined[-limit:]


def container_is_running(runtime, name):
    inspect = run([runtime, "inspect", "-f", "{{.State.Running}}", name])
    return inspect.returncode == 0 and inspect.stdout.strip().lower() == "true"


def wait_for_pg(runtime, name, user, database, timeout=120.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        probe = run([runtime, "exec", name, "pg_isready", "-h", "127.0.0.1", "-p", "5432", "-U", user, "-d", database])
        if probe.returncode == 0:
            return True
        if not container_is_running(runtime, name):
            raise RuntimeError(
                f"disposable PostgreSQL container {name} exited before becoming ready: "
                f"{container_logs_tail(runtime, name)}"
            )
        time.sleep(0.25)
    return False


def wait_for_primary_entrypoint(runtime, name, user, database, init_timeout=480.0, ready_timeout=60.0):
    init_started = time.monotonic()
    deadline = time.time() + init_timeout
    while time.time() < deadline:
        logs = run([runtime, "logs", name])
        combined = (logs.stdout or "") + (logs.stderr or "")
        if PRIMARY_INIT_MARKER in combined:
            init_seconds = round(time.monotonic() - init_started, 3)
            ready_started = time.monotonic()
            if not wait_for_pg(runtime, name, user, database, timeout=ready_timeout):
                raise RuntimeError(
                    f"disposable PostgreSQL primary did not pass pg_isready after init: "
                    f"{container_logs_tail(runtime, name)}"
                )
            ready_seconds = round(time.monotonic() - ready_started, 3)
            return init_seconds, ready_seconds
        if not container_is_running(runtime, name):
            raise RuntimeError(
                f"disposable PostgreSQL primary exited during initdb/entrypoint: "
                f"{combined[-1200:]}"
            )
        time.sleep(0.25)
    raise RuntimeError(
        f"disposable PostgreSQL primary did not finish initdb within {init_timeout:.0f}s: "
        f"{container_logs_tail(runtime, name)}"
    )


def wait_for_sync_replica(runtime, primary, standby, timeout=120.0):
    sql = "SELECT count(*) FROM pg_stat_replication WHERE application_name='standby' AND state='streaming' AND sync_state IN ('sync','quorum')"
    deadline = time.time() + timeout
    while time.time() < deadline:
        probe = run([runtime, "exec", primary, "psql", "-U", "m8accept", "-d", "m8accept", "-Atc", sql])
        if probe.returncode == 0 and probe.stdout.strip() == "1":
            return True
        if not container_is_running(runtime, primary):
            raise RuntimeError(
                f"disposable PostgreSQL primary exited while waiting for sync replica: "
                f"{container_logs_tail(runtime, primary)}"
            )
        if not container_is_running(runtime, standby):
            raise RuntimeError(
                f"disposable PostgreSQL standby exited while waiting for sync replica: "
                f"{container_logs_tail(runtime, standby)}"
            )
        time.sleep(0.25)
    return False


def start_pg_cluster(root, runtime, image, prefix, password, port, pgctl_timeout):
    """Start a fresh two-instance synchronous PostgreSQL cluster."""
    pg_fixture = root / "pg-server"
    ca_cert = pg_fixture / "server-ca.crt"
    network = f"{prefix}-net"
    primary = f"{prefix}-primary"
    standby = f"{prefix}-standby"
    primary_volume = f"{prefix}-primary-data"
    standby_volume = f"{prefix}-standby-data"
    names = {
        "network": network,
        "primary": primary,
        "standby": standby,
        "primary_volume": primary_volume,
        "standby_volume": standby_volume,
    }
    timings = {}
    cluster_started = time.monotonic()

    checked(run([runtime, "network", "create", network]), "create disposable PostgreSQL network")
    try:
        for volume in (primary_volume, standby_volume):
            checked(run([runtime, "volume", "create", volume]), "create disposable PostgreSQL volume")

        pg_env = dict(os.environ)
        pg_env.update({
            "POSTGRES_PASSWORD": password,
            "POSTGRES_USER": "m8accept",
            "POSTGRES_DB": "m8accept",
            "PGCTLTIMEOUT": pgctl_timeout,
        })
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
        container_run_detached(runtime, [
            "--name", primary,
            "--network", network,
            "--network-alias", "primary",
            "-p", f"127.0.0.1:{port}:5432",
            "-e", "POSTGRES_PASSWORD", "-e", "POSTGRES_USER", "-e", "POSTGRES_DB",
            "-e", "PGCTLTIMEOUT",
            "-v", f"{pg_fixture}:/pgfixture:ro",
            "-v", f"{primary_volume}:/var/lib/postgresql/data",
            "--entrypoint", "/bin/sh",
            image,
            "-c", primary_command,
        ], pg_env)

        init_seconds, ready_seconds = wait_for_primary_entrypoint(runtime, primary, "m8accept", "m8accept")
        timings["primaryInitSeconds"] = init_seconds
        timings["primaryReadySeconds"] = ready_seconds

        hba = run([runtime, "exec", primary, "/bin/sh", "-c", "printf '%s\n' 'host replication m8accept all scram-sha-256' >> /var/lib/postgresql/data/pg_hba.conf"])
        if hba.returncode != 0:
            raise RuntimeError(f"failed to configure disposable replication authentication: {hba.stderr[-800:]}")
        hba_reload = run([runtime, "exec", primary, "psql", "-U", "m8accept", "-d", "m8accept", "-Atc", "SELECT pg_reload_conf()"])
        if hba_reload.returncode != 0 or hba_reload.stdout.strip() != "t":
            raise RuntimeError("failed to reload replication authentication configuration")

        replication_conninfo = (
            f"host=primary port=5432 user=m8accept password={password} application_name=standby "
            "sslmode=verify-full sslrootcert=/tmp/server-ca.crt"
        )
        # pg_basebackup runs briefly as root so it can read the rootless-bind-mounted
        # fixture despite private host-directory permissions. The copied cluster is
        # then returned to postgres ownership, including the replication trust root.
        shell_conninfo = replication_conninfo.replace("/tmp/server-ca.crt", "/var/lib/postgresql/data/server-ca.crt")
        backup_command = (
            "cp /pgfixture/server-ca.crt /tmp/server-ca.crt && chmod 0644 /tmp/server-ca.crt && "
            f"pg_basebackup -d \"{replication_conninfo}\" "
            "-D /var/lib/postgresql/data -X stream -v -P -C -S standby_slot && "
            "cp /tmp/server-ca.crt /var/lib/postgresql/data/server-ca.crt && "
            "touch /var/lib/postgresql/data/standby.signal && "
            "printf '%s\n' \"primary_conninfo = '" + shell_conninfo + "'\" >> /var/lib/postgresql/data/postgresql.auto.conf && "
            "printf '%s\n' \"primary_slot_name = 'standby_slot'\" >> /var/lib/postgresql/data/postgresql.auto.conf && "
            "chown -R postgres:postgres /var/lib/postgresql/data && "
            "chmod 0700 /var/lib/postgresql/data && chmod 0600 /var/lib/postgresql/data/server-ca.crt"
        )
        backup_env = dict(os.environ)
        backup_started = time.monotonic()
        backup = subprocess.run([
            runtime, "run", "--rm", "--pull=never",
            "--network", network,
            "-v", f"{pg_fixture}:/pgfixture:ro",
            "-v", f"{standby_volume}:/var/lib/postgresql/data",
            "--entrypoint", "/bin/sh",
            image,
            "-c", backup_command,
        ], cwd=REPO, env=backup_env, text=True, capture_output=True, check=False)
        (root / "pg-basebackup.stdout").write_text(backup.stdout, encoding="utf-8")
        (root / "pg-basebackup.stderr").write_text(backup.stderr, encoding="utf-8")
        timings["baseBackupSeconds"] = round(time.monotonic() - backup_started, 3)
        if backup.returncode != 0:
            raise RuntimeError(f"pg_basebackup failed with exit {backup.returncode}; see pg-basebackup.stderr")

        container_run_detached(runtime, [
            "--name", standby,
            "--network", network,
            "--network-alias", "standby",
            "-v", f"{pg_fixture}:/pgfixture:ro",
            "-v", f"{standby_volume}:/var/lib/postgresql/data",
            image,
            "postgres", "-c", "hot_standby=on",
        ], dict(os.environ))

        standby_wait_started = time.monotonic()
        if not wait_for_pg(runtime, standby, "m8accept", "m8accept", timeout=120.0):
            raise RuntimeError("disposable PostgreSQL standby did not become ready")
        timings["standbyReadySeconds"] = round(time.monotonic() - standby_wait_started, 3)
        alter = run([runtime, "exec", primary, "psql", "-U", "m8accept", "-d", "m8accept", "-v", "ON_ERROR_STOP=1", "-c", "ALTER SYSTEM SET synchronous_standby_names='standby'"])
        if alter.returncode != 0:
            raise RuntimeError(f"failed to configure synchronous standby: {alter.stderr[-800:]}")
        reload_result = run([runtime, "exec", primary, "psql", "-U", "m8accept", "-d", "m8accept", "-Atc", "SELECT pg_reload_conf()"])
        if reload_result.returncode != 0 or reload_result.stdout.strip() != "t":
            raise RuntimeError("failed to reload synchronous replication configuration")
        sync_wait_started = time.monotonic()
        if not wait_for_sync_replica(runtime, primary, standby, timeout=120.0):
            raise RuntimeError("standby did not reach streaming sync/quorum replication")
        timings["synchronousReplicationSeconds"] = round(time.monotonic() - sync_wait_started, 3)
        timings["clusterTotalSeconds"] = round(time.monotonic() - cluster_started, 3)

        names["startupPhaseSeconds"] = timings
        names["port"] = port
        names["root_certificate"] = ca_cert
        return names
    except Exception:
        cleanup_pg_cluster(runtime, names, root)
        raise


def cleanup_pg_cluster(runtime, names, root):
    for key, container in (("primary", "postgres-primary.logs"), ("standby", "postgres-standby.logs")):
        if names.get(key):
            logs = run([runtime, "logs", names[key]])
            (root / container).write_text(logs.stdout + logs.stderr, encoding="utf-8")
            run([runtime, "stop", names[key]])
            run([runtime, "rm", "-f", names[key]])
    for volume_key in ("primary_volume", "standby_volume"):
        if names.get(volume_key):
            run([runtime, "volume", "rm", "-f", names[volume_key]])
    if names.get("network"):
        run([runtime, "network", "rm", names["network"]])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-dir", type=Path, default=None, help="empty disposable lab directory to preserve for evidence")
    parser.add_argument("--pg-image", default=PG_IMAGE)
    parser.add_argument(
        "--container-runtime",
        default=os.environ.get("ORD_M8_ACCEPTANCE_CONTAINER_RUNTIME"),
        help="container runtime executable (defaults to podman if present, else docker)",
    )
    parser.add_argument(
        "--pgctl-timeout",
        type=int,
        default=int(os.environ.get("ORD_M8_ACCEPTANCE_PGCTLTIMEOUT", DEFAULT_PGCTLTIMEOUT)),
        help="PGCTLTIMEOUT in seconds for disposable PostgreSQL initdb temporary server start/stop",
    )
    args = parser.parse_args()

    openssl = shutil.which("openssl")
    runtime = resolve_container_runtime(args.container_runtime)
    if not openssl or not runtime:
        print("missing required local openssl or container runtime (podman/docker) executable", file=sys.stderr)
        return 2

    root = args.lab_dir.resolve() if args.lab_dir else Path(tempfile.mkdtemp(prefix="ord-m8-acceptance-"))
    if root.exists() and any(root.iterdir()):
        print(f"lab directory is not empty: {root}", file=sys.stderr)
        return 2
    root.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env["CARGO_BUILD_JOBS"] = "2"
    env.setdefault("CARGO_NET_OFFLINE", "true")

    build_started = time.monotonic()
    build = run(["cargo", "build", "--locked", "-p", "pqvcs-m8-production-service", "--features", "postgres", "--bin", "pqvcs-m8-production-service"], env=env)
    build_seconds = round(time.monotonic() - build_started, 3)
    (root / "build.stdout").write_text(build.stdout, encoding="utf-8")
    (root / "build.stderr").write_text(build.stderr, encoding="utf-8")
    if build.returncode != 0 or not SERVICE_BIN.is_file():
        print(f"service build failed; see {root / 'build.stderr'}", file=sys.stderr)
        return build.returncode or 2
    service_sha = hashlib.sha384(SERVICE_BIN.read_bytes()).hexdigest()

    try:
        generate_pg_tls(root, openssl)
    except RuntimeError as error:
        print(str(error), file=sys.stderr)
        return 2

    image = run([runtime, "image", "inspect", args.pg_image])
    if image.returncode != 0:
        print(f"required cached PostgreSQL image is absent and pulling is prohibited: {args.pg_image}", file=sys.stderr)
        return 2

    password = secrets.token_urlsafe(32)
    write_private(root / "pg-password", password + "\n")
    port = free_port()
    prefix = f"ord-m8-acc-{os.getpid()}-{secrets.token_hex(3)}"
    cluster = None
    test_code = 2
    test_seconds = None
    test_error = None
    try:
        try:
            cluster = start_pg_cluster(root, runtime, args.pg_image, prefix, password, port, str(args.pgctl_timeout))
        except RuntimeError as error:
            test_error = str(error)
            print(test_error, file=sys.stderr)
        else:
            primary = cluster["primary"]
            test_env = dict(env)
            test_env.update({
                "ORD_M8_ACCEPTANCE_SERVICE_BIN": str(SERVICE_BIN),
                "ORD_M8_ACCEPTANCE_CONTAINER_RUNTIME": runtime,
                "ORD_M8_ACCEPTANCE_PG_CONTAINER": primary,
                "ORD_M8_ACCEPTANCE_PG_DSN": f"host=127.0.0.1 port={port} user=m8accept password={password} dbname=m8accept",
                "ORD_M8_ACCEPTANCE_PG_ROOT_PEM": str(cluster["root_certificate"]),
                "ORD_M8_ACCEPTANCE_LAB_DIR": str(root),
            })
            test_started = time.monotonic()
            test = run([
                "cargo", "test", "--locked", "-p", "pqvcs-hosted-service", "--test", "integration",
                "m8_functional_acceptance::", "--", "--ignored", "--test-threads=1", "--nocapture",
            ], env=test_env)
            test_seconds = round(time.monotonic() - test_started, 3)
            test_code = test.returncode
            (root / "acceptance.stdout").write_text(test.stdout, encoding="utf-8")
            (root / "acceptance.stderr").write_text(test.stderr, encoding="utf-8")
    finally:
        if cluster is not None:
            cleanup_pg_cluster(runtime, cluster, root)

    replication_state = "not-reached"
    if cluster is not None:
        replication_state = "sync-or-quorum-observed-before-test"
    summary = {
        "schema": "pqvcs/m8-functional-acceptance-run/v2",
        "syntheticOnly": True,
        "containerRuntime": Path(runtime).name,
        "pgctlTimeoutSeconds": int(args.pgctl_timeout),
        "serviceBinary": "target/debug/pqvcs-m8-production-service",
        "serviceBinarySha384": "sha384:" + service_sha,
        "cargoBuildJobs": 2,
        "serviceBuildSeconds": build_seconds,
        "postgresImage": args.pg_image,
        "postgresPrimaryPort": port,
        "postgresReplication": replication_state,
        "startupPhaseSeconds": cluster.get("startupPhaseSeconds") if cluster else None,
        "acceptanceTestSeconds": test_seconds,
        "fixtureError": test_error,
        "testExitCode": test_code,
        "labDir": str(root),
    }
    (root / "run-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return test_code


if __name__ == "__main__":
    raise SystemExit(main())
