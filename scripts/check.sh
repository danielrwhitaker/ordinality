#!/usr/bin/env bash
# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Linux and macOS counterpart of scripts/check.ps1; keep the two
# in step. Usage (from anywhere):
#   scripts/check.sh [--compile-only] [features]
#   scripts/check.sh --worker <nextest args...>
#   scripts/check.sh --ci-build --archive-file <path> [features]
#   scripts/check.sh --ci-static [features]
#   scripts/check.sh --ci-lane <NoDefaultBackend|FaultInjection|E5> [--evidence-dir <dir>] [features]
#   scripts/check.sh --ci-shard <1-4> [--archive-file <path>] [--evidence-dir <dir>] [features]
#
#   features        extra Cargo features for pqvcs-kernel (for example "mldsa-context")
#   --worker        local static checks plus targeted tests, not full CI
#   --ci-build      build the full workspace nextest archive at --archive-file and the qualification adapter
#   --ci-static     run Linux CI static checks, doctests, hosted-client unit tests, experiment-2 selftest, signing action tests, and cargo-deny
#   --ci-lane       run a single Linux CI secondary lane (NoDefaultBackend, FaultInjection, or E5)
#   --ci-shard      run a Linux CI shard (1-4) of DefaultWorkspace (plus ProductionRefusals and optional EvidenceGate on shard 1)
#   --archive-file  path to the nextest .tar.zst archive for --ci-build or --ci-shard
#   --evidence-dir  directory for serialized qualification lane evidence JSON files

set -euo pipefail

resolve_path() {
    local p="$1"
    if [[ "$p" == /* ]]; then
        printf '%s\n' "$p"
    else
        printf '%s/%s\n' "$PWD" "$p"
    fi
}

compile_only=
worker_tests=()
ci_build=
ci_static=
ci_lane=
ci_shard=
archive_file=
evidence_dir=
positional=()

if [[ "${1:-}" = --worker ]]; then
    shift
    if [[ $# -eq 0 ]] || ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "Worker checks require cargo-nextest and explicit test arguments (e.g. -p pqvcs-cli -E 'test(prop_verify)')." >&2
        exit 2
    fi
    worker_tests=("$@")
    shift "$#"
else
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --worker)
                echo "--worker cannot be combined with other mode flags." >&2
                exit 2
                ;;
            --compile-only)
                compile_only=1
                shift
                ;;
            --ci-build)
                ci_build=1
                shift
                ;;
            --ci-static)
                ci_static=1
                shift
                ;;
            --ci-lane)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--ci-lane requires one of: NoDefaultBackend, FaultInjection, E5." >&2
                    exit 2
                fi
                ci_lane="$2"
                shift 2
                ;;
            --ci-lane=*)
                ci_lane="${1#--ci-lane=}"
                shift
                ;;
            --ci-shard)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--ci-shard requires a shard index from 1 to 4." >&2
                    exit 2
                fi
                ci_shard="$2"
                shift 2
                ;;
            --ci-shard=*)
                ci_shard="${1#--ci-shard=}"
                shift
                ;;
            --archive-file)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--archive-file requires a path." >&2
                    exit 2
                fi
                archive_file="$(resolve_path "$2")"
                shift 2
                ;;
            --archive-file=*)
                val="${1#--archive-file=}"
                if [[ -z "$val" ]]; then
                    echo "--archive-file requires a path." >&2
                    exit 2
                fi
                archive_file="$(resolve_path "$val")"
                shift
                ;;
            --evidence-dir)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--evidence-dir requires a directory path." >&2
                    exit 2
                fi
                evidence_dir="$(resolve_path "$2")"
                shift 2
                ;;
            --evidence-dir=*)
                val="${1#--evidence-dir=}"
                if [[ -z "$val" ]]; then
                    echo "--evidence-dir requires a directory path." >&2
                    exit 2
                fi
                evidence_dir="$(resolve_path "$val")"
                shift
                ;;
            -*)
                echo "Unknown option: $1" >&2
                exit 2
                ;;
            *)
                positional+=("$1")
                shift
                ;;
        esac
    done
fi

ci_mode_count=0
[[ -n "$ci_build" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_static" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_lane" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_shard" ]] && ci_mode_count=$((ci_mode_count + 1))
if [[ "$ci_mode_count" -gt 1 ]]; then
    echo "--ci-build, --ci-static, --ci-lane, and --ci-shard cannot be combined." >&2
    exit 2
fi
if [[ -n "$compile_only" && "$ci_mode_count" -gt 0 ]]; then
    echo "--compile-only cannot be combined with --ci-build, --ci-static, --ci-lane, or --ci-shard." >&2
    exit 2
fi
if [[ -n "$ci_lane" ]]; then
    case "$ci_lane" in
        NoDefaultBackend|FaultInjection|E5) ;;
        *)
            echo "Invalid --ci-lane value '$ci_lane'; expected NoDefaultBackend, FaultInjection, or E5." >&2
            exit 2
            ;;
    esac
fi
if [[ -n "$ci_shard" ]]; then
    case "$ci_shard" in
        1|2|3|4) ;;
        *)
            echo "Invalid --ci-shard value '$ci_shard'; expected 1, 2, 3, or 4." >&2
            exit 2
            ;;
    esac
fi
if [[ -n "$archive_file" && -z "$ci_build" && -z "$ci_shard" ]]; then
    echo "--archive-file requires --ci-build or --ci-shard <1-4>." >&2
    exit 2
fi
if [[ -n "$ci_build" && -z "$archive_file" ]]; then
    echo "--ci-build requires --archive-file <path>." >&2
    exit 2
fi
if [[ -n "$evidence_dir" && -z "$ci_shard" && "$ci_lane" != "NoDefaultBackend" && "$ci_lane" != "FaultInjection" ]]; then
    echo "--evidence-dir requires --ci-shard <1-4> or --ci-lane <NoDefaultBackend|FaultInjection>." >&2
    exit 2
fi

cd "$(dirname "$0")/.."

nextest=(cargo nextest run --locked)
if [[ -n "$compile_only" ]]; then
    nextest+=(--no-run)
fi
feature_args=()
if [[ ${#positional[@]} -gt 0 && -n "${positional[0]}" ]]; then
    feature_args=(--features "pqvcs-kernel/${positional[0]}")
fi
if [[ -n "$archive_file" && -n "$ci_shard" && ${#feature_args[@]} -gt 0 ]]; then
    echo "Extra features cannot be combined with --archive-file when running a shard; pass features to --ci-build instead." >&2
    exit 2
fi

# shellcheck source=scripts/cargo-env.sh
. "./scripts/cargo-env.sh"

if [[ -n "${CI:-}" ]]; then
    nextest+=(--profile ci)
fi

step() {
    local name="$1"
    shift
    printf '\033[36m==> %s\033[0m\n' "$name"
    if ! "$@"; then
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        exit 1
    fi
}

run_cargo_deny() {
    local attempt rc=0
    for attempt in 1 2 3; do
        if cargo deny --locked --all-features check; then
            return 0
        fi
        rc=$?
        if (( attempt < 3 )); then
            printf 'cargo deny check failed (attempt %d/3, exit %d); retrying in %d seconds...\n' \
                "$attempt" "$rc" "$((attempt * 5))" >&2
            sleep "$((attempt * 5))"
        fi
    done
    return "$rc"
}

run_qualification_adapter() {
    if [[ -n "${PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN:-}" ]]; then
        if [[ ! -x "$PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN" ]]; then
            echo "PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN is not executable: $PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN" >&2
            exit 1
        fi
        "$PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN" "$@"
    else
        cargo run -q --locked -p pqvcs-feature-qualification-adapter -- "$@"
    fi
}

# `cargo test --doc --workspace` runs rustdoc even for crates with
# `[lib] doctest = false`, so resolve the doctest-enabled workspace packages
# from Cargo metadata and pass them explicitly.
run_doctests() {
    local metadata pkg doctest_pkg_args=()
    metadata="$(cargo metadata --locked --no-deps --format-version 1)" || return 1
    while IFS= read -r pkg; do
        [[ -n "$pkg" ]] && doctest_pkg_args+=(-p "$pkg")
    done < <("$python" -c '
import json, sys
meta = json.load(sys.stdin)
for pkg in meta["packages"]:
    if any(t.get("doctest") for t in pkg["targets"]):
        print(pkg["name"])
' <<< "$metadata")
    if [[ ${#doctest_pkg_args[@]} -eq 0 ]]; then
        echo "No workspace packages have doctests enabled." >&2
        return 1
    fi
    cargo test --locked --doc "${doctest_pkg_args[@]}" ${feature_args[@]+"${feature_args[@]}"} "$@"
}

run_onramp_action_tests() {
    if [[ "$(uname -s)" != Linux ]]; then
        return 0
    fi
    local sign_bin="${PQVCS_SIGN_BIN:-}"
    if [[ -z "$sign_bin" ]]; then
        local target_dir
        target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
        step "cargo build (pqvcs-sign)" cargo build --locked -q -p pqvcs-sign
        sign_bin="${target_dir%/}/debug/pqvcs-sign"
    fi
    step "signing action tests (default profile)" env PQVCS_SIGN_BIN="$sign_bin" bash scripts/onramp-action-test.sh default
    step "signing action tests (strict profile)" env PQVCS_SIGN_BIN="$sign_bin" bash scripts/onramp-action-test.sh strict
}

# Runs a test command while proving at least one test passed. `cargo test`
# exits zero for a mistyped filter that matches nothing, and older nextest
# configurations could be told to pass empty selections; both failure modes
# must not become silent check-script success. Output still streams live.
step_tests() {
    local name="$1" log rc total line
    shift
    log="$(mktemp)" || exit 1
    printf '\033[36m==> %s\033[0m\n' "$name"
    if "$@" 2>&1 | tee "$log"; then
        rc=0
    else
        rc=$?
    fi

    total=0
    # Piped cargo output is normally plain already; strip CSI sequences anyway
    # so a caller-forced color mode cannot hide the passed-test count.
    while IFS= read -r line; do
        if [[ "$line" =~ ([0-9]+)[[:space:]]+passed ]]; then
            total=$((total + BASH_REMATCH[1]))
        fi
    done < <(sed -E 's/\x1B\[[0-9;?]*[A-Za-z]//g' "$log")
    rm -f "$log"

    if [[ "$rc" -ne 0 ]]; then
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        exit "$rc"
    fi
    if [[ "$total" -eq 0 ]]; then
        printf '\033[31mFAILED: %s (no tests passed; empty filter or skipped run)\033[0m\n' "$name"
        exit 1
    fi
}

python=python3
if ! command -v python3 >/dev/null 2>&1; then python=python; fi

if [[ -n "${CI:-}" ]]; then
    printf -v m7_offline_runner '%q %q run' "$python" "$PWD/scripts/m7-offline.py"
    if [[ -z "${ORD_M6_OFFLINE_RUNNER:-}" ]]; then
        export ORD_M6_OFFLINE_RUNNER="$m7_offline_runner"
    fi
    if [[ -z "${ORD_M5_OFFLINE_RUNNER:-}" ]]; then
        export ORD_M5_OFFLINE_RUNNER="$m7_offline_runner"
    fi
fi

if [[ -n "$ci_build" ]]; then
    if ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "cargo-nextest is required for --ci-build." >&2
        exit 1
    fi
    mkdir -p "$(dirname "$archive_file")"
    step "cargo nextest archive" cargo nextest archive --archive-file "$archive_file" --locked --workspace ${feature_args[@]+"${feature_args[@]}"}
    step "cargo build (pqvcs-feature-qualification-adapter)" cargo build --locked -p pqvcs-feature-qualification-adapter
    printf '\033[32mLinux CI build checks passed.\033[0m\n'
    exit 0
fi

if [[ -n "$ci_static" ]]; then
    step "cargo fmt --check" cargo fmt --all -- --check
    step "locked dependency qualification and build firewall" cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .
    step "cargo clippy" cargo clippy --locked --workspace --all-targets ${feature_args[@]+"${feature_args[@]}"} -- -D warnings
    # The default pass above already lints every workspace target. Secondary
    # feature passes only lint targets affected by each feature configuration:
    # - fault-injection: pqvcs-cli's lib hooks and fault_integration test.
    # - --no-default-features: the four interim-backend libs, the pqvcs-sign
    #   and ord binaries, and the integration/backend_integration tests (kept
    #   in one Cargo invocation so dependency features remain unified).
    # - hosted-client: pqvcs-cli's opt-in hosted_transport lib module.
    # Extend these target lists if new fault-injection, interim-backend, or
    # hosted-client binaries, crates, or integration tests are added.
    step "cargo clippy (fault injection)" cargo clippy --locked -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings
    step "cargo clippy (no default features)" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --bin ord --test integration --test backend_integration -- -D warnings
    step "cargo clippy (hosted-client)" cargo clippy --locked -p pqvcs-cli --lib --features hosted-client -- -D warnings
    step "standalone format publication conformance" "$python" -m unittest discover -s docs/m4 -p 'test_standalone_format.py'
    step "M5/M6 mutation, refusal, demo, and baseline corpus" "$python" -m unittest docs/m5/test_proof_fixtures.py docs/m5/test_verifier_contract.py docs/m5/test_demo_contract.py docs/m6/test_local_baseline.py docs/m7/test_m7_offline.py
    step "cargo test --doc" run_doctests
    step_tests "cargo test (hosted-client)" cargo test --locked -p pqvcs-cli --lib --features hosted-client hosted_transport
    step "experiment-2 harness self-test" bash scripts/experiment-2/selftest.sh
    run_onramp_action_tests
    step "cargo deny check" run_cargo_deny
    printf '\033[32mLinux CI static checks passed.\033[0m\n'
    exit 0
fi

if [[ -n "$ci_lane" ]]; then
    if ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "cargo-nextest is required for --ci-lane." >&2
        exit 1
    fi
    if [[ "$ci_lane" == "E5" ]]; then
        e5_adapter_args=()
        if [[ -n "${CI:-}" ]]; then
            e5_adapter_args+=(--profile ci)
        fi
        if [[ ${#feature_args[@]} -eq 0 ]]; then
            e5_adapter_args+=(--e5-only)
        fi
        step "E5 qualified-test execution comparison" cargo run -q --locked -p pqvcs-e5-test-adapter -- ${e5_adapter_args[@]+"${e5_adapter_args[@]}"} ${feature_args[@]+"${feature_args[@]}"}
    else
        target_evidence_dir="${evidence_dir:-${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}}"
        if [[ -z "$target_evidence_dir" ]]; then
            echo "--ci-lane $ci_lane requires --evidence-dir <dir> or PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR." >&2
            exit 2
        fi
        step "feature qualification lane ($ci_lane)" run_qualification_adapter --lane "$ci_lane" --write-evidence "$target_evidence_dir"
    fi
    printf '\033[32mLinux CI lane %s checks passed.\033[0m\n' "$ci_lane"
    exit 0
fi

if [[ -n "$ci_shard" ]]; then
    if ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "cargo-nextest is required for --ci-shard." >&2
        exit 1
    fi
    target_evidence_dir="${evidence_dir:-${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}}"
    if [[ -z "$target_evidence_dir" ]]; then
        echo "--ci-shard requires --evidence-dir <dir> or PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR." >&2
        exit 2
    fi
    # Swatinem/rust-cache removes config.json from sparse registry indices.
    # Restore it before probing offline metadata so warm shard caches skip fetching.
    cargo_home="${CARGO_HOME:-$HOME/.cargo}"
    registry_index_root="$cargo_home/registry/index"
    if [[ -d "$registry_index_root" ]]; then
        for index_dir in "$registry_index_root"/index.crates.io-*; do
            if [[ -d "$index_dir/.cache" && ! -f "$index_dir/config.json" ]]; then
                printf '{"dl":"https://static.crates.io/crates","api":"https://crates.io"}\n' > "$index_dir/config.json"
            fi
        done
    fi
    # Offline AT-C20 firewall tests read the full locked crate graph.
    # Probe offline metadata first so warm shard caches skip fetching.
    if cargo metadata --format-version 1 --locked --all-features --offline >/dev/null 2>&1; then
        printf '\033[36m==> offline cargo metadata cache warm; skipping cargo fetch\033[0m\n'
    else
        step "fetch locked dependencies for offline tests" cargo fetch --locked
    fi
    if [[ -n "$archive_file" ]]; then
        if [[ ! -f "$archive_file" ]]; then
            echo "Nextest archive not found: $archive_file" >&2
            exit 1
        fi
        extract_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
        extract_dir="$(mktemp -d "${extract_base%/}/nextest-extract-XXXXXX")"
        trap 'rm -rf "$extract_dir"' EXIT
        step "feature qualification lane (DefaultWorkspace shard $ci_shard/4)" run_qualification_adapter --lane DefaultWorkspace --archive-file "$archive_file" --extract-to "$extract_dir" --partition "count:${ci_shard}/4" --write-evidence "$target_evidence_dir"
        if [[ "$ci_shard" == "1" ]]; then
            step "feature qualification lane (ProductionRefusals)" run_qualification_adapter --lane ProductionRefusals --extracted-archive-dir "$extract_dir" --write-evidence "$target_evidence_dir"
        fi
    else
        step "feature qualification lane (DefaultWorkspace shard $ci_shard/4)" run_qualification_adapter --lane DefaultWorkspace --partition "count:${ci_shard}/4" --write-evidence "$target_evidence_dir"
        if [[ "$ci_shard" == "1" ]]; then
            step "feature qualification lane (ProductionRefusals)" run_qualification_adapter --lane ProductionRefusals --write-evidence "$target_evidence_dir"
        fi
    fi
    if [[ "$ci_shard" == "1" && -n "${EVIDENCE_GATE_ARTIFACTS:-}" ]]; then
        step "evidence-only gate artifact validation" bash scripts/evidence-gate.sh "$EVIDENCE_GATE_ARTIFACTS"
    fi
    printf '\033[32mLinux CI shard %s/4 checks passed.\033[0m\n' "$ci_shard"
    exit 0
fi

if [[ -z "$compile_only" ]]; then
    step "cargo fmt --check" cargo fmt --all -- --check
fi
step "locked dependency qualification and build firewall" cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .
step "cargo clippy" cargo clippy --locked --workspace --all-targets ${feature_args[@]+"${feature_args[@]}"} -- -D warnings
# The default pass above already lints every workspace target. Scope secondary
# feature passes to feature-affected targets: pqvcs-cli's lib hooks and
# fault_integration for fault-injection, the four interim-backend libs,
# binaries (pqvcs-sign, ord), and backend/integration tests below, and
# pqvcs-cli's opt-in hosted_transport lib module for hosted-client. Extend
# these target lists if new fault-injection, interim-backend, or hosted-client
# targets are added.
step "cargo clippy (fault injection)" cargo clippy --locked -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings
# The interim (no context-string) backend must keep building and linting
# in the kernel, the signing tool (on-ramp Requirement 1.7), the ord CLI
# (M2 Requirement 1.6) and the key-file crate (M2 task 4.1).
# Run all four packages in one Cargo invocation so dependency features unify
# instead of rebuilding aws-lc-sys and syn per crate.
step "cargo clippy (no default features)" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --bin ord --test integration --test backend_integration -- -D warnings
step "cargo clippy (hosted-client)" cargo clippy --locked -p pqvcs-cli --lib --features hosted-client -- -D warnings
if (( ${#worker_tests[@]} )); then
    step_tests "worker: targeted nextest" "${nextest[@]}" "${worker_tests[@]}"
    # Separate selection so a misspelled worker filter still fails on its own.
    review=$("$python" scripts/automation/review_check.py)
    if [[ -n "$review" ]]; then
        printf '%s\n' "$review"
        step_tests "worker: M4 binding, retry and durability regressions" "${nextest[@]}" \
            -p pqvcs-server-core -p pqvcs-server-sim --lib --test integration \
            -E 'test(/^proof_composition::tests::(at18_mutant_|mismatched_subject_pin_)/) | test(/^(at07_witness_quorum|at02_independent_stop_observation)::/)'
    fi
    printf 'Worker checks passed (targeted tests only; full CI still required).\n'
    exit 0
fi
# The interim build reruns only the tests whose behavior depends on the active
# signature build (issue #20, .kiro/steering/rust-kernel.md): those under a
# module named `backend_tests` (unit tests) or `backend_*` (modules of
# tests/integration/main.rs). Both runners match `backend_` anywhere in the
# test's path.
interim=(-p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --no-default-features)
if command -v cargo-nextest >/dev/null 2>&1; then
    if [[ -n "$compile_only" ]]; then
        step "cargo nextest run (compile only)" "${nextest[@]}" --workspace ${feature_args[@]+"${feature_args[@]}"}
        step "cargo nextest run (compile only, no default features)" "${nextest[@]}" "${interim[@]}" --lib --test integration --test backend_integration -E 'test(backend_)'
        step "cargo nextest run (compile only, fault injection)" "${nextest[@]}" -p pqvcs-cli --features fault-injection --test fault_integration -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)'
        step "cargo test --no-run (hosted-client)" cargo test --locked --no-run -p pqvcs-cli --lib --features hosted-client
    else
        e5_adapter_args=(--workspace-build)
        if [[ -n "${CI:-}" ]]; then
            e5_adapter_args+=(--profile ci)
        fi
        # Extra caller-selected features are outside the canonical qualification matrix.
        if [[ ${#feature_args[@]} -gt 0 ]]; then
            step_tests "cargo nextest run (extra features)" "${nextest[@]}" --workspace --exclude pqvcs-server-core ${feature_args[@]+"${feature_args[@]}"}
        else
            e5_adapter_args+=(--e5-only)
        fi
        step "E5 qualified-test execution comparison" cargo run -q --locked -p pqvcs-e5-test-adapter -- "${e5_adapter_args[@]}" ${feature_args[@]+"${feature_args[@]}"}
        step "cargo test --doc" run_doctests
        step_tests "cargo test (hosted-client)" cargo test --locked -p pqvcs-cli --lib --features hosted-client hosted_transport
        # The adapter is the execution lane for the canonical default, backend,
        # fault-injection and production-refusal selectors; running those lanes
        # separately would duplicate the full test matrix.
        step "feature qualification exact-selector execution comparison" cargo run -q --locked -p pqvcs-feature-qualification-adapter --
        if [[ -n "${EVIDENCE_GATE_ARTIFACTS:-}" ]]; then
            step "evidence-only gate artifact validation" bash scripts/evidence-gate.sh "$EVIDENCE_GATE_ARTIFACTS"
        fi
    fi
elif [[ -n "$compile_only" ]]; then
    step "cargo test --no-run" cargo test --locked --no-run --workspace ${feature_args[@]+"${feature_args[@]}"}
    step "cargo test --no-run (no default features)" cargo test --locked --no-run "${interim[@]}" --lib --test integration --test backend_integration
    step "cargo test --no-run (fault injection)" cargo test --locked --no-run -p pqvcs-cli --features fault-injection --test fault_integration
    step "cargo test --no-run (hosted-client)" cargo test --locked --no-run -p pqvcs-cli --lib --features hosted-client
else
    printf '\033[33m==> cargo-nextest not found; falling back to cargo test\033[0m\n'
    step_tests "cargo test" cargo test --locked --workspace ${feature_args[@]+"${feature_args[@]}"}
    step_tests "cargo test (no default features, backend_ tests)" cargo test --locked "${interim[@]}" --lib --test integration --test backend_integration backend_
    step_tests "cargo test (checkout crash safety)" cargo test --locked -p pqvcs-cli --features fault-injection --test fault_integration prop_checkout_safety
    step_tests "cargo test (bridge crash safety)" cargo test --locked -p pqvcs-cli --features fault-injection --test fault_integration backend_prop_git_crash
    step_tests "cargo test (export fault injection)" cargo test --locked -p pqvcs-cli --features fault-injection --test fault_integration export_fault_env
    step_tests "cargo test (hosted-client)" cargo test --locked -p pqvcs-cli --lib --features hosted-client hosted_transport
fi
if [[ -n "$compile_only" ]]; then
    step "cargo test --doc (compile only)" run_doctests -- --list
    exit 0
fi
step "standalone format publication conformance" "$python" -m unittest discover -s docs/m4 -p 'test_standalone_format.py'
step "M5/M6 mutation, refusal, demo, and baseline corpus" "$python" -m unittest docs/m5/test_proof_fixtures.py docs/m5/test_verifier_contract.py docs/m5/test_demo_contract.py docs/m6/test_local_baseline.py docs/m7/test_m7_offline.py
step "experiment-2 harness self-test" bash scripts/experiment-2/selftest.sh
run_onramp_action_tests
step "cargo deny check" run_cargo_deny

printf '\033[32mAll checks passed.\033[0m\n'
