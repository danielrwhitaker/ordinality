#!/usr/bin/env bash
# Container entrypoint for run.sh --warm-cache. Stdin is a tar archive of main.
set -euo pipefail

repo="${1:?repository name required}"
# Match the Actions runner's checkout path for sccache's absolute path keys.
export GITHUB_WORKSPACE="/home/runner/work/$repo/$repo"
mkdir -p "$GITHUB_WORKSPACE"
cd "$GITHUB_WORKSPACE"
tar -xf -

export CI=true GITHUB_ACTIONS=true CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export RUSTC_WRAPPER=sccache CC="sccache cc"
: "${SCCACHE_DIR:?cache mount required}"
sccache --start-server
trap 'sccache --stop-server || true' EXIT

cargo fetch --locked
cargo deny fetch db
scripts/check.sh --compile-only
# Cover Linux CI lane targets and feature sets omitted by check.sh --compile-only.
cargo build --locked -p pqvcs-e5-test-adapter
cargo build --locked -p pqvcs-feature-qualification-adapter
cargo build --locked -p pqvcs-sign
cargo build --locked -p pqvcs-cli --bin ord
cargo nextest run --locked --no-run --profile ci -p pqvcs-cli-fault-tests --features fault-injection --test fault_integration
sccache --show-stats
