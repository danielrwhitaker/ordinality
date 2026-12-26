# Workspace architecture

## Crates

- `crates/pqvcs-path-guard/` - zero-I/O, zero-crypto portable path-segment guards shared across kernel, CLI, and server crates.
- `crates/pqvcs-kernel/` - domain types, canonical records, authorization primitives.
- `crates/pqvcs-sign/` - signing CLI and signature operations.
- `crates/pqvcs-sign-test-support/` - dev-only shared test helpers and smoke assertions for `pqvcs-sign` tests.
- `crates/pqvcs-keystore/` - key storage and key lifecycle.
- `crates/pqvcs-cli-core/` - shared CLI foundation: repository layout, keys, operation index, preferences, revsets, protected composition, errors, and core working-copy tree/state/conflict/ignore data models.
- `crates/pqvcs-cli-bridge-api/` - thin Git bridge contract, `BridgeContext`, summary/policy types, and `OnceLock` provider registration hook decoupling `pqvcs-cli-engine` from `pqvcs-cli-git`.
- `crates/pqvcs-cli-runtime/` - zero-git/zero-wc CLI runtime utilities: JSON envelope writer, terminal/pager styling, console prompts, trust store, operation resolution, and `RunContext`.
- `crates/pqvcs-cli-hosted/` - zero-git/zero-wc hosted preview, enrollment, status, and config commands.
- `crates/pqvcs-cli-wc/` - working-copy checkout, overlay, scanner, and 3-way tree merge.
- `crates/pqvcs-cli-git/` - colocated Git bridge, hooks, `BridgeProvider` implementation, and remote helpers.
- `crates/pqvcs-cli-engine/` - lean shared CLI command engine primitives: revsets, diff core/search, working-copy scan/prepare/finish hooks, integrate/undo orchestration, and external tool runners (decoupled from `pqvcs-cli-git`).
- `crates/pqvcs-cli-proof/` - proof construction/verification helpers, `ord proof` commands, and `ord save` / auto-pack commands.
- `crates/pqvcs-cli-rehearse/` - rehearsal engine, forge integration, `ord pr`, and `ord rehearse` commands.
- `crates/pqvcs-cli-agent/` - `ord agent`, `ord undo`, `ord redo`, and OS signal handling.
- `crates/pqvcs-cli-inspect/` - read-only inspection, diff, log, status, verify, provenance, config, git, tag, key, gc, bugreport, and version commands.
- `crates/pqvcs-cli-mutate/` - history-mutating and working-copy commands (`resolve`, `apply`, `restore`, `merge`, `rebase`, `duplicate`, `init`, `git`).
- `crates/pqvcs-cli/` - thin `ord` binary, top-level CLI parsing and dispatch, compatibility re-exports, and integration tests.
- `crates/pqvcs-cli-test-support/` - dev-only shared integration test harness for `pqvcs-cli`.
- `crates/pqvcs-hosted-client/` - standalone hosted mTLS client transport (`pqvcs-hosted-net` + `pqvcs-wire`) kept out of `pqvcs-cli`.
- `crates/pqvcs-wire/` - sans-I/O portable wire, policy, and enrollment codecs.
- `crates/pqvcs-wire-proofs/` - sans-I/O portable proof-carrying change, protected proof, offline bundle, and witness intake reconciliation codecs and verifiers.
- `crates/pqvcs-proof-verifier/` - shared cached post-quantum proof signature verifier backed by the `pqvcs-kernel` worker pool.
- `crates/pqvcs-wire-test-support/` - dev-only independent byte encoders for `pqvcs-wire` and `pqvcs-server-*` tests.
- `crates/pqvcs-server-admission/` - sans-I/O server admission, object transfer, status routing, fault runners, and release closure.
- `crates/pqvcs-server-concealment/` - sans-I/O server concealment ACL and borrow-checked `ScopePermit`.
- `crates/pqvcs-server-foundation/` - sans-I/O server foundation types: identities, time, record codec, wire constants, config, seams, and storage.
- `crates/pqvcs-server-governance/` - sans-I/O server governance workflows: reviews, carry-forward, holds, conflict resolution, detectors, and harnesses.
- `crates/pqvcs-server-hosted/` - sans-I/O server hosted archive, exit, review, scope, backup, disposal, tombstones, and stop observation.
- `crates/pqvcs-server-hosted-types/` - sans-I/O shared hosted core types (`stop_priority`, `prepare`, `git_closure_privacy`, `LandNextAction`) used by `pqvcs-server-hosted` and `pqvcs-server-admission`.
- `crates/pqvcs-server-identity/` - sans-I/O server identity replay, certificates, signing, delegations, and hard authorization.
- `crates/pqvcs-server-ops/` - sans-I/O server foundation-only operations: CAS, envelopes, merge, quota, holds, hosted incident, and operations.
- `crates/pqvcs-server-proofs/` - sans-I/O server proof composition, change proofs, offline bundles, merkle projection, and witness quorum.
- `crates/pqvcs-server-error/` - shared server error types.
- `crates/pqvcs-server-qualification/` - server qualification contracts.
- `crates/pqvcs-server-sim/` - integration simulation and scenarios.
- `crates/pqvcs-server-sim-test-support/` - dev-only shared test helpers for `pqvcs-server-sim` integration tests.
- `crates/pqvcs-hosted-net/` - mTLS 1.3 hosted transport layer.
- `crates/pqvcs-hosted-store/` - fenced PostgreSQL hosted store and custody adapters.
- `crates/pqvcs-hosted-service/` - hosted service dispatch, admission, and standalone daemon binaries.
- `crates/pqvcs-m8-production-adapter/` - standalone M8 production qualification adapter executable.
- `crates/pqvcs-m8-production-service/` - standalone M8 production TLS hosted-service executable.
- `crates/pqvcs-nextest-adapter-common/` - shared cargo-nextest subprocess runner and JSON evidence parsers for qualification adapters.
- `crates/pqvcs-evidence-gate-adapter/` - strict JSON evidence and handoff adapters.
- `crates/pqvcs-feature-qualification-adapter/` - feature qualification executable adapter.
- `crates/pqvcs-e5-test-adapter/` - E5 test lane adapter.
- `crates/pqvcs-build-firewall/` - dependency, trust-boundary, and release checks.
- `crates/pqvcs-test-git-shim/` - dev-only Git shim binaries used by `pqvcs-cli` property tests.
- `crates/pqvcs-bench/` - benchmarks.

## Entry points

- Workspace dependencies and profiles: `Cargo.toml`.
- Zero-download orientation: read `Cargo.toml` and `docs/agent-context/architecture.md` or run `python3 scripts/automation/stitch_snapshot.py workspace-map` (offline, no `cargo`/`rustup` invocation) instead of bare `cargo metadata`, which triggers a `rust-toolchain.toml` (`1.100.1`) download on fresh sandboxes. If a `stable` toolchain is already preinstalled, `RUSTUP_TOOLCHAIN=stable cargo metadata --no-deps --format-version 1` also avoids downloading `1.100.1`, but keep using the pinned toolchain for compilation, clippy, and tests.
- CLI: `crates/pqvcs-cli/src/{main,lib,cli}.rs`, `crates/pqvcs-cli/src/commands/`, `crates/pqvcs-cli-core/src/{lib,repo,ops}.rs`, `crates/pqvcs-cli-core/src/wc/`, `crates/pqvcs-cli-wc/src/wc/`, `crates/pqvcs-cli-git/src/git/`.
- Kernel / server APIs: `crates/pqvcs-kernel/src/lib.rs`, `crates/pqvcs-server-*/src/lib.rs`.
- Verification: `scripts/check.sh`, `scripts/check.ps1`, `.github/workflows/check.yml`.
