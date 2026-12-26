# M8 Disposable Local Lab (`scripts/m8_lab`)

Self-contained, out-of-harness helper for bootstrapping a disposable local W3
topology and generating a nonsecret `ORD_M7_TEST_PROFILE` JSON file for the
M8 qualification overlay (`pqvcs/m8-adapter-profile/v1`).

This tooling is synthetic and local-only. It is not part of the qualification
harness and never grants G1 admission, G3 rollout approval, or production
authority.

## Requirements

- Python 3 standard library only (Linux or Windows).
- `openssl` on `PATH` (or bundled with Git for Windows) for `init` to generate
  ephemeral self-signed ECDSA P-256 TLS 1.3 leaf certificates.
- Built service binaries (`pqvcs_m8_production_service`, `pqvcs-hosted-service`
  for `daemon backup-custody`/`telemetry-server`/`witness-operator`,
  `pqvcs_m8_production_adapter`) for `up`.
- Optional: `docker` for `--with-docker-pg` (PostgreSQL 16+ over TLS 1.3).

## Subcommands

### `init`

Generates ephemeral TLS 1.3 leaf certs under `<lab-dir>/certs/`, private keys
and a random PostgreSQL password under `<lab-dir>/secrets/` (never printed and
never embedded in `profile.json`), a Docker PostgreSQL TLS 1.3 config
(`postgres-docker.json`), and a validated `profile.json` covering all logical
identities (`SVC-HOSTED-01`, `STORE-PG-01`, `BACKUP-CUSTODY-01`,
`WITNESS-OP-01..04`, `TELEMETRY-01`).

```sh
python3 scripts/m8_lab/m8_lab.py init --lab-dir "$TMPDIR/pqvcs-m8-lab"
```

Optional flags:

- `--host 127.0.0.1` (must be a loopback IP literal; IPv6 `::1` is supported)
- `--base-port 28000` (assigns 8 sequential distinct ports)
- `--repo-root .` (computes SHA-384 digests for already-built binaries)
- `--authorization-ref local-lab-disposable-w3`
- `--pg-image postgres:16-alpine`

### `validate`

Validates a profile JSON against `docs/m8/disposable-topology-contract.md` and
the M7/M8 overlay rules (loopback-only IP literals, distinct ports, distinct
`sha384:` identity pins, distinct `secretref://m7q/...` URIs, distinct
4-dimension independence domains, and zero secret-shaped fields).

```sh
python3 scripts/m8_lab/m8_lab.py validate "$TMPDIR/pqvcs-m8-lab/profile.json"
```

### `up` / `down`

Starts or stops local service daemons with PID tracking under
`<lab-dir>/pids/` and logs under `<lab-dir>/logs/`. Fails closed if required
binaries or Docker (when `--with-docker-pg` is passed) are missing.

```sh
python3 scripts/m8_lab/m8_lab.py up --lab-dir "$TMPDIR/pqvcs-m8-lab" --bin-dir target/release
python3 scripts/m8_lab/m8_lab.py up --lab-dir "$TMPDIR/pqvcs-m8-lab" --bin-dir target/release --with-docker-pg
python3 scripts/m8_lab/m8_lab.py down --lab-dir "$TMPDIR/pqvcs-m8-lab"
```

## Tests

```sh
python3 -m unittest scripts/m8_lab/test_m8_lab.py
```
