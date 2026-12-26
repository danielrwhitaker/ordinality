# Conventions, prerequisites, and local checks

## Source boundaries

- Domain/authorization types: `crates/pqvcs-kernel/`. Signing/keys: `pqvcs-sign/`, `pqvcs-keystore/`.
- CLI orchestration: `crates/pqvcs-cli/`. Keep filesystem/process work out of the sans-I/O `pqvcs-server-*` crates; put hosted/test JSON parsing in adapter crates.
- Preserve neighboring exports in `lib.rs` and prefer module-qualified imports for new APIs. Insert declarations near neighbors, never drop existing exports.
- `Cargo.toml` pins workspace dependencies exactly; update `Cargo.lock` and firewall qualification deliberately.

## Change rules

- Read the owning module and adjacent tests before editing; keep refusals fail-closed and preserve stable error codes, bounds, and canonical ordering.
- For server/storage/publication changes, test mismatched bindings, retry, stale-writer, capacity, and no-replace behavior.
- Preserve published M4/M5 wire contracts and fixture meanings; keep local scratch files (`.agent-context-task*`, `.m5*`) out of commits.

## Prerequisites

- Pinned Rust toolchain from `rust-toolchain.toml` (`rustup toolchain install`) — required for compilation, clippy, and tests. For read-only orientation or non-Rust tasks on fresh sandboxes, avoid bare `cargo` calls (which trigger a ~20 s `rustup` download): read `Cargo.toml` and `docs/agent-context/architecture.md`, run `python3 scripts/automation/stitch_snapshot.py workspace-map`, or use `RUSTUP_TOOLCHAIN=stable cargo metadata --no-deps --format-version 1` if `stable` is already preinstalled.
- Python 3 (`python3` or `python`) for validation scripts, unittest suites, and tracked Git hooks
- `cargo-deny` (required): `cargo install --locked cargo-deny --version 0.22.3`
- `cargo-nextest` (optional; scripts fall back to `cargo test`): `cargo install --locked cargo-nextest --version 0.9.152`

## Individual check commands

```sh
cargo fmt --all -- --check
cargo run -q --locked -p pqvcs-build-firewall -- .
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p pqvcs-build-firewall --all-targets --features provenance -- -D warnings
cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings
cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli-core -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --bin ord --test integration --test backend_integration -- -D warnings
cargo test --locked -p pqvcs-hosted-client --lib
cargo deny --locked --all-features check
python3 scripts/privacy-guard.py
python3 scripts/check-action-pins.py
python3 scripts/naming-guard.py --strict-baseline
python3 scripts/check-no-path-attrs.py
python3 scripts/check-wildcard-reexports.py
python3 scripts/check-file-size-ratchet.py --check-slack --slack-tolerance 100
python3 scripts/check-cli-docs-coverage.py
python3 -m unittest discover -s scripts/automation
python3 -m unittest scripts/automation/test_ci_runner.py
python3 -m unittest discover -s scripts/m8-lab -p 'test_*.py'
python3 -m unittest discover -s docs/m4 -p 'test_standalone_format.py'
python3 -m unittest docs/m5/test_proof_fixtures.py docs/m5/test_verifier_contract.py docs/m5/test_demo_contract.py docs/m6/test_local_baseline.py docs/m7/test_m7_offline.py
bash scripts/onramp-action-test.sh [default|strict]   # Linux, offline
bash scripts/experiment-2/selftest.sh
gitleaks detect --source . --redact --verbose --exit-code 1 --log-opts "origin/main..HEAD"
```

Tracked hooks (`.githooks/pre-commit` and `.githooks/pre-push`) run `scripts/privacy-guard.py` on all staged or non-delete pushed paths, including `docs/`-only changes. Changes under `scripts/ci-runner/*` classify as `automation=true` (and `rust=false`), running `scripts/automation` unit tests (including `scripts/automation/test_ci_runner.py`) in tracked hooks and CI without invoking Cargo or `scripts/check.sh`.

Workspace defaults: bare `cargo check`, `cargo build`, and `cargo test` target `[workspace].default-members` (the production crate closure); pass `--workspace` for all workspace members (simulation, qualification, adapter, benchmark, and firewall crates).

Doctests: pass doctest-enabled packages explicitly (`cargo test --locked --doc -p <pkg>...`); avoid bare `--workspace` (runs rustdoc on `doctest = false` crates). Full suites: `scripts/check.sh` / `pwsh scripts/check.ps1`. Worker loop: `bash scripts/check.sh --worker -p <pkg> -E '<nextest filter>'`.

Reproducible build check (Windows, PowerShell 7): run `pwsh scripts/repro-record.ps1 -EnvId local-a -Work C:\repro-a\tree -Out record-a.txt` and `pwsh scripts/repro-record.ps1 -EnvId local-b -Work D:\repro-b\src -Out record-b.txt` (two separate worktree paths) to build both `ord.exe` and `pqvcs-sign.exe` and emit per-binary PE summaries (`<Out-stem>.pe.txt` and `<Out-stem>.pqvcs-sign.pe.txt`, overridable via `-PeSummaryOut` and `-SignPeSummaryOut`), then verify bit-identity with `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- compare-builds [--checksums-out repro-sha256sums.txt] record-a.txt record-b.txt` (on mismatch, inspect both PE summaries with `python3 scripts/diff-pe-summary.py record-a.pe.txt record-b.pe.txt` and `python3 scripts/diff-pe-summary.py record-a.pqvcs-sign.pe.txt record-b.pqvcs-sign.pe.txt`).
