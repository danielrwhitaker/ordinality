#!/usr/bin/env bash
# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Linux and macOS counterpart of scripts/check.ps1; keep the two
# in step. Usage (from anywhere):
#   scripts/check.sh [--with-debuginfo] [--compile-only] [features]
#   scripts/check.sh [--with-debuginfo] --worker <nextest args...>
#   scripts/check.sh --ci-build --archive-file <path> [--test-list-json <path>] [--firewall-graph-json <path>] [--active-units-file <path>] [features]
#   scripts/check.sh --ci-static [--scope-linux-rust <true|false>] [--scope-fault <true|false>] [--scope-no-default <true|false>] [--active-units-file <path>] [features]
#   scripts/check.sh --ci-doctests [features]
#   scripts/check.sh --ci-lane <NoDefaultBackend|FaultInjection|ProductionRefusals|E5> [--archive-file <path>] [--test-list-json <path>] [--evidence-dir <dir>] [--active-units-file <path>] [features]
#   scripts/check.sh --ci-shard <1-2> [--archive-file <path>] [--test-list-json <path>] [--firewall-graph-json <path>] [--evidence-dir <dir>] [features]
#
#   features         extra Cargo features for pqvcs-kernel (for example "mldsa-context")
#   --with-debuginfo opt back into line-tables-only debuginfo (overrides default debug=0)
#   --worker         local static checks plus targeted tests, not full CI
#   --ci-build       build the full workspace nextest archive at --archive-file, optional precomputed list at --test-list-json, optional precomputed firewall graph at --firewall-graph-json, and build the qualification and E5 adapters
#   --ci-static      run Linux CI static checks, hosted-client unit tests, experiment-2 selftest, signing action tests, and cargo-deny
#   --ci-doctests    run workspace doctests (cargo test --doc) for doctest-enabled crates
#   --ci-lane        run a single Linux CI secondary lane (NoDefaultBackend, FaultInjection, ProductionRefusals, or E5)
#   --ci-shard       run a Linux CI shard (1-2) of DefaultWorkspace using duration-weighted sharding
#   --archive-file   path to the nextest .tar.zst archive for --ci-build, --ci-shard, --ci-lane ProductionRefusals, or --ci-lane E5
#   --test-list-json path to the precomputed nextest list JSON for --ci-build, --ci-shard, or --ci-lane ProductionRefusals
#   --firewall-graph-json path to the precomputed Cargo.lock-bound firewall graph JSON for --ci-build or --ci-shard
#   --evidence-dir   directory for serialized qualification lane evidence JSON files
#   --scope-linux-rust whether to run Rust static checks in --ci-static (default: true; exits non-zero on omitted/invalid values)
#   --scope-fault    whether to run cargo clippy (fault-injection) in --ci-static (default: true; fails closed on omitted/invalid values)
#   --scope-no-default whether to run cargo clippy (no default features) in --ci-static (default: true; fails closed on omitted/invalid values)
#   --active-units-file optional path to append Cargo JSON artifact messages for target cache pruning (also honors CARGO_ACTIVE_UNITS_FILE)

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
with_debuginfo=
worker_tests=()
ci_build=
ci_static=
ci_doctests=
ci_lane=
ci_shard=
archive_file=
test_list_json=
firewall_graph_json=
evidence_dir=
active_units_file=
active_units_file_set=0
ci_static_scope_linux_rust="true"
ci_static_scope_linux_rust_set=0
ci_static_scope_fault="true"
ci_static_scope_fault_set=0
ci_static_scope_no_default="true"
ci_static_scope_no_default_set=0
positional=()

while [[ "${1:-}" = --with-debuginfo ]]; do
    with_debuginfo=1
    shift
done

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
            --with-debuginfo)
                with_debuginfo=1
                shift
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
            --ci-doctests)
                ci_doctests=1
                shift
                ;;
            --ci-lane)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--ci-lane requires one of: NoDefaultBackend, FaultInjection, ProductionRefusals, E5." >&2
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
                    echo "--ci-shard requires a shard index from 1 to 2." >&2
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
            --test-list-json)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--test-list-json requires a path." >&2
                    exit 2
                fi
                test_list_json="$(resolve_path "$2")"
                shift 2
                ;;
            --test-list-json=*)
                val="${1#--test-list-json=}"
                if [[ -z "$val" ]]; then
                    echo "--test-list-json requires a path." >&2
                    exit 2
                fi
                test_list_json="$(resolve_path "$val")"
                shift
                ;;
            --firewall-graph-json)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--firewall-graph-json requires a path." >&2
                    exit 2
                fi
                firewall_graph_json="$(resolve_path "$2")"
                shift 2
                ;;
            --firewall-graph-json=*)
                val="${1#--firewall-graph-json=}"
                if [[ -z "$val" ]]; then
                    echo "--firewall-graph-json requires a path." >&2
                    exit 2
                fi
                firewall_graph_json="$(resolve_path "$val")"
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
            --scope-linux-rust)
                if [[ $# -lt 2 ]]; then echo "--scope-linux-rust requires true or false." >&2; exit 2; fi
                ci_static_scope_linux_rust_set=1; ci_static_scope_linux_rust="${2:-}"; shift 2 ;;
            --scope-linux-rust=*)
                ci_static_scope_linux_rust_set=1; ci_static_scope_linux_rust="${1#--scope-linux-rust=}"; shift ;;
            --scope-fault)
                if [[ $# -lt 2 ]]; then echo "--scope-fault requires a value argument." >&2; exit 2; fi
                ci_static_scope_fault_set=1; ci_static_scope_fault="${2:-}"; shift 2 ;;
            --scope-fault=*)
                ci_static_scope_fault_set=1; ci_static_scope_fault="${1#--scope-fault=}"; shift ;;
            --scope-no-default)
                if [[ $# -lt 2 ]]; then echo "--scope-no-default requires a value argument." >&2; exit 2; fi
                ci_static_scope_no_default_set=1; ci_static_scope_no_default="${2:-}"; shift 2 ;;
            --scope-no-default=*)
                ci_static_scope_no_default_set=1; ci_static_scope_no_default="${1#--scope-no-default=}"; shift ;;
            --active-units-file)
                if [[ $# -lt 2 ]]; then
                    echo "--active-units-file requires a path argument." >&2
                    exit 2
                fi
                active_units_file_set=1
                if [[ -n "${2:-}" ]]; then
                    active_units_file="$(resolve_path "$2")"
                else
                    active_units_file=""
                fi
                shift 2
                ;;
            --active-units-file=*)
                active_units_file_set=1
                val="${1#--active-units-file=}"
                if [[ -n "$val" ]]; then
                    active_units_file="$(resolve_path "$val")"
                else
                    active_units_file=""
                fi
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
[[ -n "$ci_doctests" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_lane" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_shard" ]] && ci_mode_count=$((ci_mode_count + 1))
if [[ "$ci_mode_count" -gt 1 ]]; then
    echo "--ci-build, --ci-static, --ci-doctests, --ci-lane, and --ci-shard cannot be combined." >&2
    exit 2
fi
if [[ -n "$compile_only" && "$ci_mode_count" -gt 0 ]]; then
    echo "--compile-only cannot be combined with --ci-build, --ci-static, --ci-doctests, --ci-lane, or --ci-shard." >&2
    exit 2
fi
if [[ -n "$ci_lane" ]]; then
    case "$ci_lane" in
        NoDefaultBackend|FaultInjection|ProductionRefusals|E5) ;;
        *)
            echo "Invalid --ci-lane value '$ci_lane'; expected NoDefaultBackend, FaultInjection, ProductionRefusals, or E5." >&2
            exit 2
            ;;
    esac
fi
if [[ -n "$ci_shard" ]]; then
    case "$ci_shard" in
        1|2) ;;
        *)
            echo "Invalid --ci-shard value '$ci_shard'; expected 1 or 2." >&2
            exit 2
            ;;
    esac
fi
if [[ -n "$archive_file" && -z "$ci_build" && -z "$ci_shard" && "$ci_lane" != "E5" && "$ci_lane" != "ProductionRefusals" ]]; then
    echo "--archive-file requires --ci-build, --ci-shard <1-2>, --ci-lane ProductionRefusals, or --ci-lane E5." >&2
    exit 2
fi
if [[ -n "$test_list_json" && -z "$ci_build" && -z "$ci_shard" && "$ci_lane" != "ProductionRefusals" ]]; then
    echo "--test-list-json requires --ci-build, --ci-shard <1-2>, or --ci-lane ProductionRefusals." >&2
    exit 2
fi
if [[ -n "$firewall_graph_json" && -z "$ci_build" && -z "$ci_shard" ]]; then
    echo "--firewall-graph-json requires --ci-build or --ci-shard <1-2>." >&2
    exit 2
fi
if [[ -n "$ci_build" && -z "$archive_file" ]]; then
    echo "--ci-build requires --archive-file <path>." >&2
    exit 2
fi
if [[ ( "$ci_static_scope_linux_rust_set" -eq 1 || "$ci_static_scope_fault_set" -eq 1 || "$ci_static_scope_no_default_set" -eq 1 ) && -z "$ci_static" ]]; then
    echo "--scope-linux-rust, --scope-fault, and --scope-no-default require --ci-static." >&2
    exit 2
fi
if [[ "$ci_static_scope_linux_rust_set" -eq 1 && "$ci_static_scope_linux_rust" != "true" && "$ci_static_scope_linux_rust" != "false" ]]; then
    echo "Invalid --scope-linux-rust value '$ci_static_scope_linux_rust'; expected true or false." >&2
    exit 2
fi
if [[ -n "$evidence_dir" && -z "$ci_shard" && "$ci_lane" != "NoDefaultBackend" && "$ci_lane" != "FaultInjection" && "$ci_lane" != "ProductionRefusals" ]]; then
    echo "--evidence-dir requires --ci-shard <1-2> or --ci-lane <NoDefaultBackend|FaultInjection|ProductionRefusals>." >&2
    exit 2
fi

if [[ "$active_units_file_set" -eq 0 && -n "${CARGO_ACTIVE_UNITS_FILE:-}" ]]; then
    active_units_file="$(resolve_path "$CARGO_ACTIVE_UNITS_FILE")"
fi

worker_changed_files_file=""
if [[ -n "${ORD_WORKER_CHANGED_FILES_FILE:-}" ]]; then
    worker_changed_files_file="$(resolve_path "$ORD_WORKER_CHANGED_FILES_FILE")"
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
interim=(-p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli-core -p pqvcs-cli-bridge-api -p pqvcs-cli-runtime -p pqvcs-cli-hosted -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli-engine -p pqvcs-cli-proof -p pqvcs-cli-rehearse -p pqvcs-cli-agent -p pqvcs-cli-inspect -p pqvcs-cli-mutate -p pqvcs-cli -p pqvcs-keystore --no-default-features)
clippy_message_format_args=()
if [[ -n "$active_units_file" ]]; then
    clippy_message_format_args=(--message-format=json-render-diagnostics)
fi
if [[ -n "$archive_file" && ( -n "$ci_shard" || "$ci_lane" == "E5" || "$ci_lane" == "ProductionRefusals" ) && ${#feature_args[@]} -gt 0 ]]; then
    echo "Extra features cannot be combined with --archive-file when running a shard, ProductionRefusals, or E5 lane; pass features to --ci-build instead." >&2
    exit 2
fi

# shellcheck source=scripts/cargo-env.sh
. "./scripts/cargo-env.sh"

if [[ -n "$with_debuginfo" ]]; then
    export CARGO_PROFILE_DEV_DEBUG="line-tables-only"
    export CARGO_PROFILE_TEST_DEBUG="line-tables-only"
else
    if [[ -z "${CARGO_PROFILE_DEV_DEBUG:-}" ]]; then
        export CARGO_PROFILE_DEV_DEBUG=0
    fi
    if [[ -z "${CARGO_PROFILE_TEST_DEBUG:-}" ]]; then
        export CARGO_PROFILE_TEST_DEBUG=0
    fi
fi

if [[ -n "${CI:-}" ]]; then
    nextest+=(--profile ci)
fi

step_rc() {
    local name="$1" rc=0
    shift
    printf '\033[36m==> %s\033[0m\n' "$name"
    if "$@"; then
        return 0
    else
        rc=$?
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        return "$rc"
    fi
}

step() {
    if ! step_rc "$@"; then
        exit 1
    fi
}

record_cargo_json_units_rc() {
    local name="$1" rc=0
    shift
    if [[ -z "$active_units_file" ]]; then
        step_rc "$name" "$@"
        return $?
    fi
    mkdir -p "$(dirname "$active_units_file")"
    printf '\033[36m==> %s\033[0m\n' "$name"
    if "$@" >> "$active_units_file"; then
        return 0
    else
        rc=$?
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        return "$rc"
    fi
}

record_cargo_json_units() {
    local rc=0
    if ! record_cargo_json_units_rc "$@"; then
        rc=$?
        exit "$rc"
    fi
}

run_recorded_cargo_tests_rc() {
    local label="$1"
    shift
    local build_args=()
    while [[ "$#" -gt 0 && "$1" != "::" ]]; do build_args+=("$1"); shift; done
    shift
    if [[ -n "$active_units_file" ]]; then
        local build_rc=0
        record_cargo_json_units_rc "build and record active Cargo units ($label)" cargo test --locked --no-run --message-format=json-render-diagnostics "${build_args[@]}" || build_rc=$?
        (( build_rc == 0 )) || return "$build_rc"
    fi
    step_tests_rc "cargo test ($label)" cargo test --locked "${build_args[@]}" "$@"
}
run_adapter_lib_tests_rc() { run_recorded_cargo_tests_rc "adapter crates" -p pqvcs-e5-test-adapter -p pqvcs-feature-qualification-adapter --lib ::; }
run_firewall_provenance_tests_rc() { run_recorded_cargo_tests_rc "pqvcs-build-firewall provenance" -p pqvcs-build-firewall --features provenance --test integration :: -- at_c20_provenance provenance_bounded_reads; }

# Swatinem/rust-cache removes config.json from sparse registry indices.
# Restore it before Cargo runs in CI modes so warm registry caches skip
# crates.io index network stalls.
restore_sparse_registry_config() {
    local cargo_home="${CARGO_HOME:-${HOME:+$HOME/.cargo}}"
    if [[ -z "$cargo_home" ]]; then
        return 0
    fi
    local registry_index_root="$cargo_home/registry/index"
    local index_dir
    if [[ -d "$registry_index_root" ]]; then
        for index_dir in "$registry_index_root"/index.crates.io-*; do
            [[ -d "$index_dir" ]] || continue
            if [[ -d "$index_dir/.cache" && ! -f "$index_dir/config.json" ]]; then
                printf '{"dl":"https://static.crates.io/crates","api":"https://crates.io"}\n' > "$index_dir/config.json"
            fi
        done
    fi
}

bg_job_limit() {
    local cpus=2
    if command -v nproc >/dev/null 2>&1; then
        cpus="$(nproc 2>/dev/null || echo 2)"
    elif command -v getconf >/dev/null 2>&1; then
        cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
    elif command -v sysctl >/dev/null 2>&1; then
        cpus="$(sysctl -n hw.ncpu 2>/dev/null || echo 2)"
    fi
    if [[ ! "$cpus" =~ ^[0-9]+$ ]] || (( cpus < 1 )); then
        cpus=1
    elif (( cpus > 4 )); then
        cpus=4
    fi
    printf '%s\n' "$cpus"
}

kill_pid_tree() {
    local pid="$1"
    if [[ -z "$pid" ]]; then
        return 0
    fi
    kill -STOP "$pid" 2>/dev/null || true
    local children=() child
    if command -v pgrep >/dev/null 2>&1; then
        while IFS= read -r child; do
            if [[ -n "$child" ]]; then
                children+=("$child")
            fi
        done < <(pgrep -P "$pid" 2>/dev/null || true)
    elif command -v pkill >/dev/null 2>&1; then
        pkill -P "$pid" 2>/dev/null || true
    fi
    kill "$pid" 2>/dev/null || true
    kill -CONT "$pid" 2>/dev/null || true
    for child in "${children[@]+"${children[@]}"}"; do
        kill_pid_tree "$child"
    done
    wait "$pid" 2>/dev/null || true
}

bg_pool_pids=()

bg_pool_prune() {
    local still_running=() pid
    for pid in "${bg_pool_pids[@]+"${bg_pool_pids[@]}"}"; do
        if kill -0 "$pid" 2>/dev/null; then
            still_running+=("$pid")
        else
            wait "$pid" 2>/dev/null || true
        fi
    done
    bg_pool_pids=("${still_running[@]+"${still_running[@]}"}")
}

bg_pool_wait_slot() {
    local max_jobs="$1"
    bg_pool_prune
    while (( ${#bg_pool_pids[@]} >= max_jobs )); do
        if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 3) )); then
            wait -n 2>/dev/null || true
            bg_pool_prune
        else
            wait "${bg_pool_pids[0]}" 2>/dev/null || true
            bg_pool_pids=("${bg_pool_pids[@]:1}")
            bg_pool_prune
        fi
    done
}

bg_pool_launch() {
    local max_jobs="$1" prefix="$2"
    shift 2
    bg_pool_wait_slot "$max_jobs"
    run_bg_step "$prefix" "$@" &
    bg_pool_pids+=("$!")
}

bg_pool_wait_all() {
    local pid
    for pid in "${bg_pool_pids[@]+"${bg_pool_pids[@]}"}"; do
        wait "$pid" 2>/dev/null || true
    done
    bg_pool_pids=()
}

bg_pool_cleanup() {
    local pid
    for pid in "${bg_pool_pids[@]+"${bg_pool_pids[@]}"}"; do
        kill_pid_tree "$pid"
    done
    bg_pool_pids=()
}

run_bg_step() {
    local prefix="$1" rc=0
    shift
    if "$@" >"${prefix}.log" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    printf '%s\n' "$rc" > "${prefix}.rc"
}

flush_bg_step() {
    local name="$1" prefix="$2" rc=1
    printf '\033[36m==> %s\033[0m\n' "$name"
    if [[ -f "${prefix}.log" ]]; then
        cat "${prefix}.log"
    fi
    if [[ -f "${prefix}.rc" ]]; then
        rc="$(cat "${prefix}.rc")"
    fi
    if [[ "$rc" -ne 0 ]]; then
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        return "$rc"
    fi
    return 0
}

run_cargo_deny() {
    local metadata_path="${1:-}"
    local deny_args=()
    if [[ -n "$metadata_path" ]]; then
        deny_args+=(--metadata-path "$metadata_path")
    fi
    deny_args+=(--locked --all-features check)
    local attempt rc=0
    for attempt in 1 2 3; do
        if cargo deny "${deny_args[@]}"; then
            return 0
        else
            rc=$?
        fi
        if (( attempt < 3 )); then
            printf 'cargo deny check failed (attempt %d/3, exit %d); retrying in %d seconds...\n' \
                "$attempt" "$rc" "$((attempt * 5))" >&2
            sleep "$((attempt * 5))"
        fi
    done
    return "$rc"
}

generate_static_cargo_metadata() {
    local out_path="$1"
    local tmp_path="${out_path}.tmp.$$"
    if cargo metadata --locked --format-version 1 --all-features --offline > "$tmp_path" 2>/dev/null; then
        mv "$tmp_path" "$out_path"
        return 0
    fi
    rm -f "$tmp_path"
    if cargo metadata --locked --format-version 1 --all-features > "$tmp_path"; then
        mv "$tmp_path" "$out_path"
        return 0
    fi
    rm -f "$tmp_path"
    return 1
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

run_e5_test_adapter() {
    if [[ -n "${PQVCS_E5_TEST_ADAPTER_BIN:-}" ]]; then
        if [[ ! -x "$PQVCS_E5_TEST_ADAPTER_BIN" ]]; then
            echo "PQVCS_E5_TEST_ADAPTER_BIN is not executable: $PQVCS_E5_TEST_ADAPTER_BIN" >&2
            exit 1
        fi
        "$PQVCS_E5_TEST_ADAPTER_BIN" "$@"
    else
        cargo run -q --locked -p pqvcs-e5-test-adapter -- "$@"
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
    if [[ -n "$active_units_file" ]]; then
        mkdir -p "$(dirname "$active_units_file")"
        local line
        cargo test --locked --doc --message-format=json-render-diagnostics "${doctest_pkg_args[@]}" ${feature_args[@]+"${feature_args[@]}"} "$@" | {
            while IFS= read -r line || [[ -n "$line" ]]; do
                if [[ "$line" == "{"* ]]; then
                    printf '%s\n' "$line" >&3
                else
                    printf '%s\n' "$line"
                fi
            done
        } 3>> "$active_units_file"
    else
        cargo test --locked --doc "${doctest_pkg_args[@]}" ${feature_args[@]+"${feature_args[@]}"} "$@"
    fi
}

run_wire_table_checks() {
    step "M4 wire table check" "$python" docs/m4/gen_wire_table.py --check
    step "M7 wire table check" "$python" docs/m7/gen_wire_table.py --check
}

run_m8_static_conformance_suites() {
    local suite_path m8_static_suites=()
    while IFS= read -r suite_path; do [[ -n "$suite_path" ]] && m8_static_suites+=("$suite_path"); done < <(LC_ALL=C find docs/m8 -maxdepth 1 -type f -name 'test_*.py' ! -name 'test_qualification_cases.py' | LC_ALL=C sort)
    if [[ ${#m8_static_suites[@]} -eq 0 ]]; then echo "No static conformance suites found in docs/m8." >&2; return 1; fi
    "$python" -m unittest "${m8_static_suites[@]}"
}

run_static_conformance_suites() {
    (
        local conf_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}" conf_tmp conf_jobs rc=0 suite
        conf_tmp="$(mktemp -d "${conf_tmp_base%/}/ord-static-conformance-XXXXXX")"
        bg_pool_pids=()
        trap 'bg_pool_cleanup; [[ -n "${conf_tmp:-}" ]] && rm -rf "$conf_tmp"' EXIT INT TERM
        conf_jobs="$(bg_job_limit)"
        bg_pool_launch "$conf_jobs" "$conf_tmp/conformance_m7" "$python" -m unittest discover -s docs/m7 -p 'test_*.py'
        bg_pool_launch "$conf_jobs" "$conf_tmp/conformance_m8_static" run_m8_static_conformance_suites
        for suite in m4 m5 m6; do bg_pool_launch "$conf_jobs" "$conf_tmp/conformance_$suite" "$python" -m unittest discover -s "docs/$suite" -p 'test_*.py'; done
        bg_pool_wait_all

        for suite in m4 m5 m6 m7; do flush_bg_step "conformance suites (docs/$suite)" "$conf_tmp/conformance_$suite" || rc=$?; done
        flush_bg_step "conformance suites (docs/m8 static)" "$conf_tmp/conformance_m8_static" || rc=$?
        exit "$rc"
    )
}

run_m8_binary_conformance_suite() {
    local target_dir ord_bin
    target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
    ord_bin="${ORD_M8_REPLAY_BIN:-}"
    if [[ -z "$ord_bin" ]]; then
        ord_bin="${target_dir%/}/debug/ord"
        if [[ ! -x "$ord_bin" ]]; then
            cargo build --locked -q -p pqvcs-cli --bin ord
        fi
    fi
    env ORD_M8_REPLAY_BIN="$ord_bin" "$python" -m unittest docs/m8/test_qualification_cases.py
}

run_binary_conformance_suites() {
    local target_dir ord_bin
    target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
    ord_bin="${ORD_M8_REPLAY_BIN:-}"
    if [[ -z "$ord_bin" ]]; then
        if [[ -n "$active_units_file" ]]; then
            record_cargo_json_units "cargo build (pqvcs-cli)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-cli --bin ord
        else
            step "cargo build (pqvcs-cli)" cargo build --locked -q -p pqvcs-cli --bin ord
        fi
        ord_bin="${target_dir%/}/debug/ord"
    fi
    step "conformance suites (docs/m8 binary)" env ORD_M8_REPLAY_BIN="$ord_bin" "$python" -m unittest docs/m8/test_qualification_cases.py
}

resolve_onramp_bash() {
    local os candidate major
    os="$(uname -s)"
    case "$os" in
        Linux)
            printf '%s\n' "bash"
            return 0
            ;;
        Darwin)
            command -v jq >/dev/null 2>&1 || return 1
            for candidate in "${BASH:-}" "$(command -v bash 2>/dev/null || true)" /opt/homebrew/bin/bash /usr/local/bin/bash; do
                [[ -n "$candidate" && -x "$candidate" ]] || continue
                major="$("$candidate" -c 'printf "%s\n" "${BASH_VERSINFO[0]:-0}"' 2>/dev/null || echo 0)"
                if [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 4 )); then
                    printf '%s\n' "$candidate"
                    return 0
                fi
            done
            return 1
            ;;
        *)
            return 1
            ;;
    esac
}

run_onramp_action_tests() {
    local onramp_bash
    if ! onramp_bash="$(resolve_onramp_bash)"; then
        return 0
    fi
    local sign_bin="${PQVCS_SIGN_BIN:-}"
    if [[ -z "$sign_bin" ]]; then
        local target_dir
        target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
        step "cargo build (pqvcs-sign)" cargo build --locked -q -p pqvcs-sign
        sign_bin="${target_dir%/}/debug/pqvcs-sign"
    fi
    local default_log strict_log default_pid strict_pid default_rc=0 strict_rc=0
    default_log="$(mktemp)" || exit 1
    strict_log="$(mktemp)" || exit 1
    env PQVCS_SIGN_BIN="$sign_bin" "$onramp_bash" scripts/onramp-action-test.sh default >"$default_log" 2>&1 &
    default_pid=$!
    env PQVCS_SIGN_BIN="$sign_bin" "$onramp_bash" scripts/onramp-action-test.sh strict >"$strict_log" 2>&1 &
    strict_pid=$!
    wait "$default_pid" || default_rc=$?
    wait "$strict_pid" || strict_rc=$?

    printf '\033[36m==> signing action tests (default profile)\033[0m\n'
    cat "$default_log"
    if [[ "$default_rc" -ne 0 ]]; then
        printf '\033[31mFAILED: signing action tests (default profile)\033[0m\n'
    fi
    printf '\033[36m==> signing action tests (strict profile)\033[0m\n'
    cat "$strict_log"
    if [[ "$strict_rc" -ne 0 ]]; then
        printf '\033[31mFAILED: signing action tests (strict profile)\033[0m\n'
    fi
    rm -f "$default_log" "$strict_log"
    if [[ "$default_rc" -ne 0 || "$strict_rc" -ne 0 ]]; then
        exit 1
    fi
}

# Runs a test command while proving at least one test passed. `cargo test`
# exits zero for a mistyped filter that matches nothing, and older nextest
# configurations could be told to pass empty selections; both failure modes
# must not become silent check-script success. Output still streams live.
step_tests_rc() {
    local name="$1" log rc total line
    shift
    log="$(mktemp)" || return 1
    printf '\033[36m==> %s\033[0m\n' "$name"
    if "$@" 2>&1 | tee "$log"; then
        rc=0
    else
        rc=$?
    fi

    total=0
    # Piped cargo output is normally plain already; strip CSI sequences anyway
    # so a caller-forced color mode cannot hide the passed-test count.
    local esc
    esc="$(printf '\033')"
    while IFS= read -r line; do
        if [[ "$line" =~ ([0-9]+)[[:space:]]+passed ]]; then
            total=$((total + BASH_REMATCH[1]))
        fi
    done < <(sed -E "s/${esc}\[[0-9;?]*[A-Za-z]//g" "$log")
    rm -f "$log"

    if [[ "$rc" -ne 0 ]]; then
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        return "$rc"
    fi
    if [[ "$total" -eq 0 ]]; then
        printf '\033[31mFAILED: %s (no tests passed; empty filter or skipped run)\033[0m\n' "$name"
        return 1
    fi
    return 0
}

step_tests() {
    local rc=0
    if ! step_tests_rc "$@"; then
        rc=$?
        exit "$rc"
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

ci_archive_exclude_args=(
    --exclude pqvcs-e5-test-adapter
    --exclude pqvcs-feature-qualification-adapter
)
ci_archive_bin_allowlist_file=".config/nextest-archive-bins.txt"
ci_archive_target_args=(--lib --tests)

load_ci_archive_target_args() {
    ci_archive_target_args=(--lib --tests)
    if [[ ! -f "$ci_archive_bin_allowlist_file" ]]; then
        echo "Missing archive binary allowlist: $ci_archive_bin_allowlist_file" >&2
        exit 1
    fi
    local raw_bin_line bin_name
    while IFS= read -r raw_bin_line || [[ -n "$raw_bin_line" ]]; do
        bin_name="${raw_bin_line%%#*}"
        bin_name="${bin_name#"${bin_name%%[![:space:]]*}"}"
        bin_name="${bin_name%"${bin_name##*[![:space:]]}"}"
        if [[ -n "$bin_name" ]]; then
            ci_archive_target_args+=(--bin "$bin_name")
        fi
    done < "$ci_archive_bin_allowlist_file"
    if [[ "${#ci_archive_target_args[@]}" -le 2 ]]; then
        echo "Archive binary allowlist is empty: $ci_archive_bin_allowlist_file" >&2
        exit 1
    fi
}

generate_precomputed_test_list() {
    local out_path="$1"
    local tmp_path="${out_path}.tmp.$$"
    mkdir -p "$(dirname "$out_path")"
    if cargo nextest list --locked --workspace "${ci_archive_exclude_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"} --run-ignored all -E 'default()' --message-format json > "$tmp_path"; then
        mv "$tmp_path" "$out_path"
    else
        rm -f "$tmp_path"
        return 1
    fi
}

if [[ ( "$ci_mode_count" -gt 0 || -n "${CI:-}" ) && ( -z "$ci_shard" || -z "$archive_file" ) ]]; then
    restore_sparse_registry_config
fi

if [[ -n "$ci_build" ]]; then
    if ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "cargo-nextest is required for --ci-build." >&2
        exit 1
    fi
    mkdir -p "$(dirname "$archive_file")"
    load_ci_archive_target_args
    step "cargo nextest archive" cargo nextest archive --archive-file "$archive_file" --zstd-level 1 --locked --workspace "${ci_archive_exclude_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}
    if [[ -n "$test_list_json" ]]; then
        step "cargo nextest list (precomputed default-workspace)" generate_precomputed_test_list "$test_list_json"
    fi
    if [[ -n "$active_units_file" ]]; then
        record_cargo_json_units "record active Cargo units (workspace)" cargo test --locked --no-run --message-format=json-render-diagnostics --workspace "${ci_archive_exclude_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}
    fi
    if [[ -n "$active_units_file" ]]; then
        record_cargo_json_units "cargo build (pqvcs-feature-qualification-adapter, pqvcs-e5-test-adapter)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-feature-qualification-adapter -p pqvcs-e5-test-adapter
    else
        step "cargo build (pqvcs-feature-qualification-adapter, pqvcs-e5-test-adapter)" cargo build --locked -p pqvcs-feature-qualification-adapter -p pqvcs-e5-test-adapter
    fi
    if [[ -n "$firewall_graph_json" ]]; then
        step "generate precomputed firewall graph" "$python" scripts/generate-firewall-graph.py --output "$firewall_graph_json"
    fi
    printf '\033[32mLinux CI build checks passed.\033[0m\n'
    exit 0
fi

if [[ -n "$ci_static" ]]; then
    static_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
    static_tmp="$(mktemp -d "${static_tmp_base%/}/ord-ci-static-XXXXXX")"
    pid_a=""
    pid_b=""
    pid_metadata=""
    pid_onramp_default=""
    pid_onramp_strict=""
    cleanup_ci_static() {
        local pid
        for pid in "${pid_a:-}" "${pid_b:-}" "${pid_metadata:-}" "${pid_onramp_default:-}" "${pid_onramp_strict:-}"; do
            if [[ -n "$pid" ]]; then
                kill_pid_tree "$pid"
            fi
        done
        if [[ -n "${static_tmp:-}" ]]; then
            rm -rf "$static_tmp"
        fi
    }
    trap cleanup_ci_static EXIT INT TERM

    static_metadata_json="$static_tmp/cargo-metadata.json"
    static_fmt_receipt="$static_tmp/fmt-parity.json"
    static_wildcard_receipt="$static_tmp/wildcard-reexports.json"
    static_python_imports_receipt="$static_tmp/python-imports.json"
    firewall_bin=""

    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
        target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
        firewall_bin="${target_dir%/}/debug/pqvcs-build-firewall"
        run_bg_step "$static_tmp/metadata" generate_static_cargo_metadata "$static_metadata_json" &
        pid_metadata=$!
        if [[ -n "$active_units_file" ]]; then
            record_cargo_json_units "cargo build (pqvcs-build-firewall)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-build-firewall
        else
            step "cargo build (pqvcs-build-firewall)" cargo build --locked -q -p pqvcs-build-firewall
        fi
        wait "$pid_metadata" || true; pid_metadata=""
        static_metadata_rc=0
        flush_bg_step "cargo metadata (shared static graph)" "$static_tmp/metadata" || static_metadata_rc=$?
        if [[ "$static_metadata_rc" -ne 0 ]]; then exit "$static_metadata_rc"; fi

        # Worker A: unified formatting + 1-to-1 discovery parity and cargo-deny policy checks
        # (do not lock target/ or package cache).
        (
            run_bg_step "$static_tmp/fmt" "$python" scripts/check_fmt.py --metadata-path "$static_metadata_json" --verify-parity --parity-receipt "$static_fmt_receipt"
            run_bg_step "$static_tmp/deny" run_cargo_deny "$static_metadata_json"
        ) &
        pid_a=$!
    else
        printf '\033[36m==> Rust static checks (skipped; --scope-linux-rust false)\033[0m\n'
    fi

    # Worker B: prebuilt firewall binary, Python suites, and experiment-2 selftest.
    # Run independent checks concurrently with a bounded worker pool (longest first
    # to avoid straggler tails) while flushing logs in exact deterministic order below.
    worker_b_jobs="$(bg_job_limit)"
    (
        export PYTHONDONTWRITEBYTECODE=1
        if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
            export ORD_CARGO_METADATA_PATH="$static_metadata_json"
            export ORD_FMT_PARITY_RECEIPT="$static_fmt_receipt"
            export ORD_FMT_PARITY_RC_PATH="$static_tmp/fmt.rc"
        fi
        export ORD_WILDCARD_REEXPORTS_RECEIPT="$static_wildcard_receipt"
        export ORD_WILDCARD_REEXPORTS_RC_PATH="$static_tmp/wildcard_reexports.rc"
        export ORD_PYTHON_IMPORTS_RECEIPT="$static_python_imports_receipt"
        export ORD_PYTHON_IMPORTS_RC_PATH="$static_tmp/python_imports.rc"
        bg_pool_pids=()
        trap bg_pool_cleanup EXIT INT TERM
        bg_pool_launch "$worker_b_jobs" "$static_tmp/visibility_ratchet" "$python" scripts/check-visibility-ratchet.py
        if [[ "$ci_static_scope_linux_rust" != "false" ]]; then bg_pool_launch "$worker_b_jobs" "$static_tmp/check_fmt_tests" "$python" -m unittest scripts/test_check_fmt.py; fi
        bg_pool_launch "$worker_b_jobs" "$static_tmp/static_guard_tests" "$python" -m unittest scripts/test_check_python_imports.py scripts/test_check_wildcard_reexports.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/python_imports" "$python" scripts/check-python-imports.py --receipt-path "$static_python_imports_receipt"
        bg_pool_launch "$worker_b_jobs" "$static_tmp/wildcard_reexports" "$python" scripts/check-wildcard-reexports.py --receipt-path "$static_wildcard_receipt"
        if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
            bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m4" "$python" -m unittest discover -s docs/m4 -p 'test_*.py'
            bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m7" "$python" -m unittest discover -s docs/m7 -p 'test_*.py'
            bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m8_static" run_m8_static_conformance_suites
        fi
        bg_pool_launch "$worker_b_jobs" "$static_tmp/m9_corpus" "$python" -m unittest discover -s docs/m9 -p 'test_*.py'
        bg_pool_launch "$worker_b_jobs" "$static_tmp/artifact_schemas" "$python" -m unittest scripts/test_artifact_schemas.py scripts/test_artifact_schemas_batch.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/experiment2" bash scripts/experiment-2/selftest.sh
        bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m5" "$python" -m unittest discover -s docs/m5 -p 'test_*.py'
        bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m6" "$python" -m unittest discover -s docs/m6 -p 'test_*.py'
        bg_pool_launch "$worker_b_jobs" "$static_tmp/legacy_names" "$python" scripts/naming-guard.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/file_size_ratchet" "$python" scripts/check-file-size-ratchet.py --check-slack
        bg_pool_launch "$worker_b_jobs" "$static_tmp/cli_mldsa_cfg" "$python" scripts/check-cli-mldsa-cfg.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/no_path_attrs" "$python" scripts/check-no-path-attrs.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/archive_bin_allowlist" "$python" scripts/check-archive-bin-allowlist.py
        if [[ "$ci_static_scope_linux_rust" != "false" ]]; then bg_pool_launch "$worker_b_jobs" "$static_tmp/firewall" "$firewall_bin" --metadata-path "$static_metadata_json" .; fi
        bg_pool_launch "$worker_b_jobs" "$static_tmp/wire_m4" "$python" docs/m4/gen_wire_table.py --check
        bg_pool_launch "$worker_b_jobs" "$static_tmp/wire_m7" "$python" docs/m7/gen_wire_table.py --check
        bg_pool_launch "$worker_b_jobs" "$static_tmp/cli_docs" "$python" scripts/check-cli-docs-coverage.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/snapshot_drift" "$python" scripts/automation/stitch_snapshot.py check
        bg_pool_launch "$worker_b_jobs" "$static_tmp/doc_honesty" "$python" -m unittest discover -s scripts -p 'test_doc_honesty.py'
        bg_pool_launch "$worker_b_jobs" "$static_tmp/prototype_audit" "$python" docs/prototypes/prototype_audit.py --json
        bg_pool_launch "$worker_b_jobs" "$static_tmp/prototype_audit_tests" "$python" -m unittest docs/prototypes/test_prototype_audit.py
        bg_pool_wait_all
        trap - EXIT INT TERM
    ) &
    pid_b=$!

    fg_rc=0
    onramp_launched=0
    onramp_bash=""
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
        record_cargo_json_units_rc "cargo clippy" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked --workspace --lib --bins --tests --examples ${feature_args[@]+"${feature_args[@]}"} ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?
        # The default pass above already lints every workspace target (including
        # pqvcs-hosted-client). Secondary feature passes only lint targets affected
        # by each feature configuration:
        # - fault-injection: additive optional feature on pqvcs-cli-core and
        #   pqvcs-cli (lib hooks and fault_integration).
        # - --no-default-features: the three mldsa-context-gated crates
        #   (pqvcs-kernel, pqvcs-sign, pqvcs-keystore), the pqvcs-sign binary, and
        #   their integration tests (kept in one Cargo invocation so dependency
        #   features remain unified). The four CLI crates have no mldsa-context cfg
        #   gates (enforced by scripts/check-cli-mldsa-cfg.py) and are still built
        #   and tested with --no-default-features in NoDefaultBackend.
        # Extend these target lists if new fault-injection or mldsa-context-gated
        # binaries, crates, or integration tests are added.
        if [[ "$fg_rc" -eq 0 ]]; then
            if [[ "$ci_static_scope_fault" != "false" ]]; then
                record_cargo_json_units_rc "cargo clippy (fault-injection)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?
            else
                printf '\033[36m==> cargo clippy (fault-injection) (skipped; outside fault closure)\033[0m\n'
            fi
        fi
        if [[ "$fg_rc" -eq 0 ]]; then
            if [[ "$ci_static_scope_no_default" != "false" ]]; then
                record_cargo_json_units_rc "cargo clippy (no default features)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?
                [[ "$fg_rc" -eq 0 ]] && { record_cargo_json_units_rc "cargo clippy (pqvcs-sign https-transport)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?; }
            else
                printf '\033[36m==> cargo clippy (no default features) (skipped; outside no_default closure)\033[0m\n'
            fi
        fi
        if [[ "$fg_rc" -eq 0 ]]; then record_cargo_json_units_rc "cargo clippy (pqvcs-build-firewall provenance)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-build-firewall --all-targets --features provenance ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?; fi

        if [[ "$fg_rc" -eq 0 ]] && onramp_bash="$(resolve_onramp_bash)"; then
            sign_bin="${PQVCS_SIGN_BIN:-}"
            if [[ -z "$sign_bin" ]]; then
                if [[ -n "$active_units_file" ]]; then
                    record_cargo_json_units_rc "cargo build (pqvcs-sign)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-sign || fg_rc=$?
                else
                    step_rc "cargo build (pqvcs-sign)" cargo build --locked -q -p pqvcs-sign || fg_rc=$?
                fi
                sign_bin="${target_dir%/}/debug/pqvcs-sign"
            fi
            if [[ "$fg_rc" -eq 0 ]]; then
                (
                    run_bg_step "$static_tmp/onramp_default" env PQVCS_SIGN_BIN="$sign_bin" "$onramp_bash" scripts/onramp-action-test.sh default
                ) &
                pid_onramp_default=$!
                (
                    run_bg_step "$static_tmp/onramp_strict" env PQVCS_SIGN_BIN="$sign_bin" "$onramp_bash" scripts/onramp-action-test.sh strict
                ) &
                pid_onramp_strict=$!
                onramp_launched=1
            fi
        fi

        if [[ "$fg_rc" -eq 0 ]]; then run_adapter_lib_tests_rc || fg_rc=$?; fi
        if [[ "$fg_rc" -eq 0 ]]; then run_firewall_provenance_tests_rc || fg_rc=$?; fi
    fi

    if [[ -n "$pid_a" ]]; then wait "$pid_a" || true; pid_a=""; fi
    wait "$pid_b" || true
    pid_b=""
    if [[ "$onramp_launched" -eq 1 ]]; then
        wait "$pid_onramp_default" || true; pid_onramp_default=""
        wait "$pid_onramp_strict" || true; pid_onramp_strict=""
    fi

    bg_rc=0
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "cargo fmt --check" "$static_tmp/fmt" || bg_rc=$?; fi
    flush_bg_step "legacy naming guard" "$static_tmp/legacy_names" || bg_rc=$?
    flush_bg_step "no #[path] attributes" "$static_tmp/no_path_attrs" || bg_rc=$?
    flush_bg_step "wildcard re-export check" "$static_tmp/wildcard_reexports" || bg_rc=$?
    flush_bg_step "python import hygiene check" "$static_tmp/python_imports" || bg_rc=$?
    flush_bg_step "CLI mldsa-context cfg guard" "$static_tmp/cli_mldsa_cfg" || bg_rc=$?
    flush_bg_step "archive binary allowlist" "$static_tmp/archive_bin_allowlist" || bg_rc=$?
    flush_bg_step "file-size ratchet" "$static_tmp/file_size_ratchet" || bg_rc=$?
    flush_bg_step "visibility ratchet" "$static_tmp/visibility_ratchet" || bg_rc=$?
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "locked dependency qualification and build firewall" "$static_tmp/firewall" || bg_rc=$?; fi
    flush_bg_step "M4 wire table check" "$static_tmp/wire_m4" || bg_rc=$?
    flush_bg_step "M7 wire table check" "$static_tmp/wire_m7" || bg_rc=$?
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "conformance suites (docs/m4)" "$static_tmp/conformance_m4" || bg_rc=$?; fi
    flush_bg_step "conformance suites (docs/m5)" "$static_tmp/conformance_m5" || bg_rc=$?
    flush_bg_step "conformance suites (docs/m6)" "$static_tmp/conformance_m6" || bg_rc=$?
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
        flush_bg_step "conformance suites (docs/m7)" "$static_tmp/conformance_m7" || bg_rc=$?
        flush_bg_step "conformance suites (docs/m8 static)" "$static_tmp/conformance_m8_static" || bg_rc=$?
    fi
    flush_bg_step "CLI user-guide documentation coverage" "$static_tmp/cli_docs" || bg_rc=$?
    flush_bg_step "M9 corpus, schema and byte-identical tests" "$static_tmp/m9_corpus" || bg_rc=$?
    flush_bg_step "context doc and snapshot drift check" "$static_tmp/snapshot_drift" || bg_rc=$?
    flush_bg_step "artifact JSON Schema validation" "$static_tmp/artifact_schemas" || bg_rc=$?
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "parallel rustfmt helper unit tests" "$static_tmp/check_fmt_tests" || bg_rc=$?; fi
    flush_bg_step "static guardrail unit tests" "$static_tmp/static_guard_tests" || bg_rc=$?
    flush_bg_step "documentation honesty check" "$static_tmp/doc_honesty" || bg_rc=$?
    flush_bg_step "prototype suite audit" "$static_tmp/prototype_audit" || bg_rc=$?
    flush_bg_step "prototype audit unit tests" "$static_tmp/prototype_audit_tests" || bg_rc=$?
    flush_bg_step "experiment-2 harness self-test" "$static_tmp/experiment2" || bg_rc=$?
    if [[ "$onramp_launched" -eq 1 ]]; then
        flush_bg_step "signing action tests (default profile)" "$static_tmp/onramp_default" || bg_rc=$?
        flush_bg_step "signing action tests (strict profile)" "$static_tmp/onramp_strict" || bg_rc=$?
    fi
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "cargo deny check" "$static_tmp/deny" || bg_rc=$?; fi

    if [[ "$fg_rc" -ne 0 ]]; then
        exit "$fg_rc"
    fi
    if [[ "$bg_rc" -ne 0 ]]; then exit "$bg_rc"; fi
    printf '\033[32mLinux CI static checks passed.\033[0m\n'
    exit 0
fi

if [[ -n "$ci_doctests" ]]; then
    step "cargo test --doc" run_doctests
    printf '\033[32mLinux CI doctests passed.\033[0m\n'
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
        if [[ -n "$archive_file" ]]; then
            if [[ ! -f "$archive_file" ]]; then
                echo "Nextest archive not found: $archive_file" >&2
                exit 1
            fi
            extract_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
            extract_dir="$(mktemp -d "${extract_base%/}/nextest-extract-XXXXXX")"
            trap 'rm -rf "$extract_dir"' EXIT
            step "E5 qualified-test execution comparison" run_e5_test_adapter ${e5_adapter_args[@]+"${e5_adapter_args[@]}"} --archive-file "$archive_file" --extract-to "$extract_dir"
            extracted_ord_bin="${ORD_M8_REPLAY_BIN:-$extract_dir/target/debug/ord}"
            if [[ ! -x "$extracted_ord_bin" ]]; then
                echo "Extracted ord binary not found or not executable: $extracted_ord_bin" >&2
                exit 1
            fi
            ORD_M8_REPLAY_BIN="$extracted_ord_bin" run_binary_conformance_suites
        else
            step "E5 qualified-test execution comparison" run_e5_test_adapter ${e5_adapter_args[@]+"${e5_adapter_args[@]}"} ${feature_args[@]+"${feature_args[@]}"}
            if [[ -n "$active_units_file" ]]; then
                if [[ -z "${PQVCS_E5_TEST_ADAPTER_BIN:-}" ]]; then
                    record_cargo_json_units "record active Cargo units (E5 adapter)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-e5-test-adapter
                fi
                record_cargo_json_units "record active Cargo units (E5)" cargo test --locked --no-run --message-format=json-render-diagnostics -p pqvcs-server-admission -p pqvcs-server-concealment -p pqvcs-server-foundation -p pqvcs-server-governance -p pqvcs-server-hosted -p pqvcs-server-identity -p pqvcs-server-ops -p pqvcs-server-proofs -p pqvcs-server-qualification ${feature_args[@]+"${feature_args[@]}"}
            fi
            run_binary_conformance_suites
        fi
    elif [[ "$ci_lane" == "ProductionRefusals" ]]; then
        target_evidence_dir="${evidence_dir:-${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}}"
        if [[ -z "$target_evidence_dir" ]]; then
            echo "--ci-lane ProductionRefusals requires --evidence-dir <dir> or PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR." >&2
            exit 2
        fi
        test_list_args=()
        if [[ -n "$test_list_json" ]]; then
            if [[ ! -f "$test_list_json" ]]; then
                echo "Precomputed nextest list not found: $test_list_json" >&2
                exit 1
            fi
            test_list_args=(--test-list-json "$test_list_json")
        fi
        if [[ -n "$archive_file" ]]; then
            if [[ ! -f "$archive_file" ]]; then
                echo "Nextest archive not found: $archive_file" >&2
                exit 1
            fi
            extract_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
            extract_dir="$(mktemp -d "${extract_base%/}/nextest-extract-XXXXXX")"
            trap 'rm -rf "$extract_dir"' EXIT
            step "feature qualification lane (ProductionRefusals)" run_qualification_adapter --lane ProductionRefusals --archive-file "$archive_file" --extract-to "$extract_dir" ${test_list_args[@]+"${test_list_args[@]}"} --write-evidence "$target_evidence_dir"
        else
            step "feature qualification lane (ProductionRefusals)" run_qualification_adapter --lane ProductionRefusals ${test_list_args[@]+"${test_list_args[@]}"} --write-evidence "$target_evidence_dir"
        fi
        if [[ -n "${EVIDENCE_GATE_ARTIFACTS:-}" ]]; then
            step "evidence-only gate artifact validation" bash scripts/evidence-gate.sh "$EVIDENCE_GATE_ARTIFACTS"
        fi
    else
        target_evidence_dir="${evidence_dir:-${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}}"
        if [[ -z "$target_evidence_dir" ]]; then
            echo "--ci-lane $ci_lane requires --evidence-dir <dir> or PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR." >&2
            exit 2
        fi
        step "feature qualification lane ($ci_lane)" run_qualification_adapter --lane "$ci_lane" --write-evidence "$target_evidence_dir"
        if [[ -n "$active_units_file" ]]; then
            if [[ -z "${PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN:-}" ]]; then
                record_cargo_json_units "record active Cargo units (qualification adapter)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-feature-qualification-adapter
            fi
            if [[ "$ci_lane" == "NoDefaultBackend" ]]; then
                record_cargo_json_units "record active Cargo units (no default features)" cargo test --locked --no-run --message-format=json-render-diagnostics "${interim[@]}" --lib --test integration --test unit_backend --test backend_integration
            elif [[ "$ci_lane" == "FaultInjection" ]]; then
                record_cargo_json_units "record active Cargo units (fault injection)" cargo test --locked --no-run --message-format=json-render-diagnostics -p pqvcs-cli --features fault-injection --test fault_integration
            fi
        fi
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
    extract_dir=""
    if [[ -n "$archive_file" ]]; then
        if [[ ! -f "$archive_file" ]]; then
            echo "Nextest archive not found: $archive_file" >&2
            exit 1
        fi
        extract_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
        extract_dir="$(mktemp -d "${extract_base%/}/nextest-extract-XXXXXX")"
        trap 'rm -rf "$extract_dir"' EXIT
    fi
    if [[ -n "$firewall_graph_json" ]]; then
        if [[ ! -f "$firewall_graph_json" ]]; then
            echo "Precomputed firewall graph not found: $firewall_graph_json" >&2
            exit 1
        fi
        export PQVCS_FIREWALL_PRECOMPUTED_GRAPH="$firewall_graph_json"
    fi
    if [[ -n "$archive_file" && -n "${PQVCS_FIREWALL_PRECOMPUTED_GRAPH:-}" ]]; then
        if [[ ! -f "$PQVCS_FIREWALL_PRECOMPUTED_GRAPH" ]]; then
            echo "Precomputed firewall graph not found: $PQVCS_FIREWALL_PRECOMPUTED_GRAPH" >&2
            exit 1
        fi
        printf '\033[36m==> shard %s/2 using precomputed firewall graph; skipping offline cargo metadata check\033[0m\n' "$ci_shard"
    else
        # Offline AT-C20 firewall tests read the full locked crate graph when no
        # precomputed firewall graph is supplied. Probe offline metadata first
        # so warm shard caches skip fetching.
        if cargo metadata --format-version 1 --locked --all-features --offline >/dev/null 2>&1; then
            printf '\033[36m==> offline cargo metadata cache warm; skipping cargo fetch\033[0m\n'
        else
            step "fetch locked dependencies for offline tests" cargo fetch --locked
        fi
    fi
    test_list_args=()
    if [[ -n "$test_list_json" ]]; then
        if [[ ! -f "$test_list_json" ]]; then
            echo "Precomputed nextest list not found: $test_list_json" >&2
            exit 1
        fi
        test_list_args=(--test-list-json "$test_list_json")
    fi
    shard_weights_file="${ORD_LINUX_SHARD_WEIGHTS_FILE:-.config/linux-shard-weights.json}"
    shard_weights_args=(--shard-weights "$shard_weights_file")
    if [[ -n "$archive_file" ]]; then
        step "feature qualification lane (DefaultWorkspace shard $ci_shard/2)" run_qualification_adapter --lane DefaultWorkspace --archive-file "$archive_file" --extract-to "$extract_dir" ${test_list_args[@]+"${test_list_args[@]}"} --partition "weighted:${ci_shard}/2" "${shard_weights_args[@]}" --write-evidence "$target_evidence_dir"
    else
        step "feature qualification lane (DefaultWorkspace shard $ci_shard/2)" run_qualification_adapter --lane DefaultWorkspace ${test_list_args[@]+"${test_list_args[@]}"} --partition "weighted:${ci_shard}/2" "${shard_weights_args[@]}" --write-evidence "$target_evidence_dir"
    fi
    printf '\033[32mLinux CI shard %s/2 checks passed.\033[0m\n' "$ci_shard"
    exit 0
fi

if (( ${#worker_tests[@]} )); then
    worker_scoped=0
    worker_run_firewall=1
    worker_clippy_fault=1
    worker_clippy_no_default=1
    worker_existing_files=()
    worker_wildcard_files=()
    worker_clippy_pkg_args=()

    if [[ -n "$worker_changed_files_file" && -f "$worker_changed_files_file" && -r "$worker_changed_files_file" ]]; then
        if worker_plan_out="$("$python" scripts/ci-scope-graph.py --repo-root . --worker-plan < "$worker_changed_files_file" 2>/dev/null | tr -d '\r')"; then
            scope_fault=""
            scope_no_default=""
            worker_fail_closed=1
            plan_clippy_no_default=1
            while IFS= read -r plan_line; do
                case "$plan_line" in
                    fault=true|fault=false) scope_fault="${plan_line#fault=}" ;;
                    no_default=true|no_default=false) scope_no_default="${plan_line#no_default=}" ;;
                    FAIL_CLOSED=0) worker_fail_closed=0 ;;
                    FAIL_CLOSED=1) worker_fail_closed=1 ;;
                    CLIPPY_NO_DEFAULT=0) plan_clippy_no_default=0 ;;
                    CLIPPY_NO_DEFAULT=1) plan_clippy_no_default=1 ;;
                    CRATE=*) worker_clippy_pkg_args+=(-p "${plan_line#CRATE=}") ;;
                    EXISTING=*) worker_existing_files+=("${plan_line#EXISTING=}") ;;
                    WILDCARD=*) worker_wildcard_files+=("${plan_line#WILDCARD=}") ;;
                esac
            done <<< "$worker_plan_out"

            if [[ -n "$scope_fault" && -n "$scope_no_default" && "$worker_fail_closed" -eq 0 ]]; then
                worker_scoped=1
                if [[ "$scope_fault" == "true" ]]; then
                    worker_clippy_fault=1
                else
                    worker_clippy_fault=0
                fi
                worker_clippy_no_default="$plan_clippy_no_default"
                if [[ "${ORD_WORKER_NEEDS_DEPS:-1}" == "0" ]]; then
                    worker_run_firewall=0
                else
                    worker_run_firewall=1
                fi
            fi
        fi
    fi

    worker_skip_naming_guard=0; [[ "${ORD_WORKER_SKIP_NAMING_GUARD:-0}" == "1" ]] && worker_skip_naming_guard=1

    worker_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
    worker_tmp="$(mktemp -d "${worker_tmp_base%/}/ord-worker-static-XXXXXX")"
    worker_bg_pid=""
    worker_metadata_pid=""
    cleanup_worker_static() {
        local pid
        for pid in "${worker_bg_pid:-}" "${worker_metadata_pid:-}"; do
            [[ -n "$pid" ]] && kill_pid_tree "$pid"
        done
        worker_bg_pid=""
        worker_metadata_pid=""
        if [[ -n "${worker_tmp:-}" ]]; then
            rm -rf "$worker_tmp"
            worker_tmp=""
        fi
    }
    trap cleanup_worker_static EXIT
    trap 'cleanup_worker_static; exit 130' INT
    trap 'cleanup_worker_static; exit 143' TERM

    worker_run_static=1
    worker_run_wildcard=1
    if [[ "$worker_scoped" -eq 1 && ${#worker_existing_files[@]} -eq 0 ]]; then
        printf '\033[36m==> static checks (skipped; no existing changed files)\033[0m\n'
        worker_run_static=0
        worker_run_wildcard=0
    elif [[ "$worker_scoped" -eq 1 && ${#worker_wildcard_files[@]} -eq 0 ]]; then
        worker_run_wildcard=0
    fi

    worker_firewall_bin=""
    worker_metadata_json=""
    if [[ "$worker_run_firewall" -eq 1 ]]; then
        target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
        worker_firewall_bin="${target_dir%/}/debug/pqvcs-build-firewall"
        worker_metadata_json="$worker_tmp/cargo-metadata.json"
        run_bg_step "$worker_tmp/metadata" generate_static_cargo_metadata "$worker_metadata_json" &
        worker_metadata_pid=$!
        step "cargo build (pqvcs-build-firewall)" cargo build --locked -q -p pqvcs-build-firewall
        wait "$worker_metadata_pid" || true
        worker_metadata_pid=""
        worker_metadata_rc=0
        flush_bg_step "cargo metadata (shared static graph)" "$worker_tmp/metadata" || worker_metadata_rc=$?
        if [[ "$worker_metadata_rc" -ne 0 ]]; then
            exit "$worker_metadata_rc"
        fi
    else
        printf '\033[36m==> locked dependency qualification and build firewall (skipped; no dependency or manifest changes)\033[0m\n'
    fi

    worker_has_bg=0
    if [[ "$worker_run_static" -eq 1 || "$worker_run_firewall" -eq 1 ]]; then
        worker_has_bg=1
        worker_bg_jobs="$(bg_job_limit)"
        (
            export PYTHONDONTWRITEBYTECODE=1
            bg_pool_pids=()
            trap bg_pool_cleanup EXIT INT TERM
            if [[ "$worker_run_static" -eq 1 ]]; then
                worker_static_args=()
                worker_wildcard_args=()
                if [[ "$worker_scoped" -eq 1 ]]; then
                    worker_static_args=("${worker_existing_files[@]}")
                    worker_wildcard_args=("${worker_wildcard_files[@]}")
                fi
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/visibility_ratchet" "$python" scripts/check-visibility-ratchet.py
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/fmt" "$python" scripts/check_fmt.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                [[ "$worker_run_wildcard" -eq 1 ]] && bg_pool_launch "$worker_bg_jobs" "$worker_tmp/wildcard_reexports" "$python" scripts/check-wildcard-reexports.py ${worker_wildcard_args[@]+"${worker_wildcard_args[@]}"}
                [[ "$worker_skip_naming_guard" -eq 0 ]] && bg_pool_launch "$worker_bg_jobs" "$worker_tmp/legacy_names" "$python" scripts/naming-guard.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/file_size_ratchet" "$python" scripts/check-file-size-ratchet.py --check-slack ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/cli_mldsa_cfg" "$python" scripts/check-cli-mldsa-cfg.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/no_path_attrs" "$python" scripts/check-no-path-attrs.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/archive_bin_allowlist" "$python" scripts/check-archive-bin-allowlist.py ${worker_static_args[@]+"${worker_static_args[@]}"}
            fi
            if [[ "$worker_run_firewall" -eq 1 ]]; then
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/firewall" "$worker_firewall_bin" --metadata-path "$worker_metadata_json" .
            fi
            bg_pool_wait_all
            trap - EXIT INT TERM
        ) &
        worker_bg_pid=$!
    fi

    worker_fg_rc=0
    if [[ "$worker_scoped" -eq 1 && ${#worker_clippy_pkg_args[@]} -gt 0 ]]; then
        step_rc "cargo clippy" cargo clippy --locked "${worker_clippy_pkg_args[@]}" --lib --bins --tests --examples ${feature_args[@]+"${feature_args[@]}"} -- -D warnings || worker_fg_rc=$?
    else
        step_rc "cargo clippy" cargo clippy --locked --workspace --lib --bins --tests --examples ${feature_args[@]+"${feature_args[@]}"} -- -D warnings || worker_fg_rc=$?
    fi

    if [[ "$worker_fg_rc" -eq 0 ]]; then
        if [[ "$worker_clippy_fault" -eq 1 ]]; then
            step_rc "cargo clippy (fault-injection)" cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings || worker_fg_rc=$?
        else
            printf '\033[36m==> cargo clippy (fault-injection) (skipped; outside fault closure)\033[0m\n'
        fi
    fi

    if [[ "$worker_fg_rc" -eq 0 ]]; then
        if [[ "$worker_clippy_no_default" -eq 1 ]]; then
            step_rc "cargo clippy (no default features)" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core -- -D warnings || worker_fg_rc=$?
            [[ "$worker_fg_rc" -eq 0 ]] && { step_rc "cargo clippy (pqvcs-sign https-transport)" cargo clippy --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration -- -D warnings || worker_fg_rc=$?; }
        else
            printf '\033[36m==> cargo clippy (no default features) (skipped; outside no_default closure)\033[0m\n'
        fi
    fi

    worker_bg_rc=0
    if [[ "$worker_has_bg" -eq 1 ]]; then
        wait "$worker_bg_pid" || true
        worker_bg_pid=""
        if [[ "$worker_run_static" -eq 1 ]]; then
            flush_bg_step "cargo fmt --check" "$worker_tmp/fmt" || worker_bg_rc=$?
            if [[ "$worker_skip_naming_guard" -eq 0 ]]; then
                flush_bg_step "legacy naming guard" "$worker_tmp/legacy_names" || worker_bg_rc=$?
            else
                printf '\033[36m==> legacy naming guard (skipped; already verified by pre-push)\033[0m\n'
            fi
            flush_bg_step "no #[path] attributes" "$worker_tmp/no_path_attrs" || worker_bg_rc=$?
            flush_bg_step "CLI mldsa-context cfg guard" "$worker_tmp/cli_mldsa_cfg" || worker_bg_rc=$?
            flush_bg_step "archive binary allowlist" "$worker_tmp/archive_bin_allowlist" || worker_bg_rc=$?
            flush_bg_step "file-size ratchet" "$worker_tmp/file_size_ratchet" || worker_bg_rc=$?
            flush_bg_step "visibility ratchet" "$worker_tmp/visibility_ratchet" || worker_bg_rc=$?
            if [[ "$worker_run_wildcard" -eq 1 ]]; then
                flush_bg_step "wildcard re-export check" "$worker_tmp/wildcard_reexports" || worker_bg_rc=$?
            fi
        fi
        if [[ "$worker_run_firewall" -eq 1 ]]; then
            flush_bg_step "locked dependency qualification and build firewall" "$worker_tmp/firewall" || worker_bg_rc=$?
        fi
    fi

    cleanup_worker_static
    trap - EXIT INT TERM
    if [[ "$worker_fg_rc" -ne 0 ]]; then
        exit "$worker_fg_rc"
    fi
    if [[ "$worker_bg_rc" -ne 0 ]]; then
        exit "$worker_bg_rc"
    fi

    step_tests "worker: targeted nextest" "${nextest[@]}" "${worker_tests[@]}"
    # Separate selection so a misspelled worker filter still fails on its own.
    review=$("$python" scripts/automation/review_check.py)
    if [[ -n "$review" ]]; then
        printf '%s\n' "$review"
        step_tests "worker: M4 binding, retry and durability regressions" "${nextest[@]}" \
            -p pqvcs-server-proofs -p pqvcs-server-sim --lib --test unit --test integration \
            -E 'test(/^proof_composition::(tests::)?(at18_mutant_|mismatched_subject_pin_)/) | test(/^(at07_witness_quorum|at02_independent_stop_observation)::/)'
    fi
    printf 'Worker checks passed (targeted tests only; full CI still required).\n'
    exit 0
fi

local_static_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
local_static_tmp="$(mktemp -d "${local_static_tmp_base%/}/ord-local-static-XXXXXX")"
local_static_pid=""
local_metadata_pid=""
e5_evidence_tmp=""
local_tmp=""
bg_pool_pids=()
cleanup_local_run() {
    bg_pool_cleanup
    if [[ -n "${local_static_pid:-}" ]]; then
        kill_pid_tree "$local_static_pid"
        local_static_pid=""
    fi
    if [[ -n "${local_metadata_pid:-}" ]]; then
        kill_pid_tree "$local_metadata_pid"
        local_metadata_pid=""
    fi
    if [[ -n "${local_tmp:-}" ]]; then
        rm -rf "$local_tmp"
        local_tmp=""
    fi
    if [[ -n "${e5_evidence_tmp:-}" ]]; then
        rm -rf "$e5_evidence_tmp"
        e5_evidence_tmp=""
    fi
    if [[ -n "${local_static_tmp:-}" ]]; then
        rm -rf "$local_static_tmp"
        local_static_tmp=""
    fi
}
trap cleanup_local_run EXIT INT TERM

target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
firewall_bin="${target_dir%/}/debug/pqvcs-build-firewall"
local_static_metadata_json="$local_static_tmp/cargo-metadata.json"
local_static_fmt_receipt="$local_static_tmp/fmt-parity.json"
mkdir -p "$local_static_tmp/pre"
local_metadata_prefix="$local_static_tmp/pre/metadata"
run_bg_step "$local_metadata_prefix" generate_static_cargo_metadata "$local_static_metadata_json" &
local_metadata_pid=$!
step "cargo build (pqvcs-build-firewall)" cargo build --locked -q -p pqvcs-build-firewall
wait "$local_metadata_pid" || true
local_metadata_pid=""
local_metadata_rc=0
flush_bg_step "cargo metadata (shared static graph)" "$local_metadata_prefix" || local_metadata_rc=$?
if [[ "$local_metadata_rc" -ne 0 ]]; then
    exit "$local_metadata_rc"
fi

local_static_jobs="$(bg_job_limit)"
(
    export PYTHONDONTWRITEBYTECODE=1
    bg_pool_pids=()
    trap bg_pool_cleanup EXIT INT TERM
    if [[ -z "$compile_only" ]]; then
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/visibility_ratchet" "$python" scripts/check-visibility-ratchet.py
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/deny" run_cargo_deny "$local_static_metadata_json"
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/fmt" "$python" scripts/check_fmt.py --metadata-path "$local_static_metadata_json" --verify-parity --parity-receipt "$local_static_fmt_receipt"
    fi
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/python_imports" "$python" scripts/check-python-imports.py
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/wildcard_reexports" "$python" scripts/check-wildcard-reexports.py
    if [[ -z "$compile_only" ]]; then
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/legacy_names" "$python" scripts/naming-guard.py
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/file_size_ratchet" "$python" scripts/check-file-size-ratchet.py --check-slack
    fi
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/cli_mldsa_cfg" "$python" scripts/check-cli-mldsa-cfg.py
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/archive_bin_allowlist" "$python" scripts/check-archive-bin-allowlist.py
    if [[ -z "$compile_only" ]]; then
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/no_path_attrs" "$python" scripts/check-no-path-attrs.py
    fi
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/firewall" "$firewall_bin" --metadata-path "$local_static_metadata_json" .
    bg_pool_wait_all
    trap - EXIT INT TERM
) &
local_static_pid=$!

local_fg_rc=0
step_rc "cargo clippy" cargo clippy --locked --workspace --lib --bins --tests --examples ${feature_args[@]+"${feature_args[@]}"} -- -D warnings || local_fg_rc=$?
# Scope secondary feature passes to feature-affected targets: fault-injection
# (pqvcs-cli-wc/git/cli), --no-default-features (mldsa-context-gated crates
# pqvcs-kernel/sign/keystore unified in one Cargo call; CLI crates enforced by
# check-cli-mldsa-cfg.py), pqvcs-sign's opt-in https-transport feature, and
# pqvcs-build-firewall's provenance feature. Extend these target lists if new
# feature-gated targets are added.
if [[ "$local_fg_rc" -eq 0 ]]; then step_rc "cargo clippy (fault-injection)" cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings || local_fg_rc=$?; fi
if [[ "$local_fg_rc" -eq 0 ]]; then step_rc "cargo clippy (no default features)" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core -- -D warnings || local_fg_rc=$?; fi
if [[ "$local_fg_rc" -eq 0 ]]; then step_rc "cargo clippy (pqvcs-sign https-transport)" cargo clippy --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration -- -D warnings || local_fg_rc=$?; fi
if [[ "$local_fg_rc" -eq 0 ]]; then step_rc "cargo clippy (pqvcs-build-firewall provenance)" cargo clippy --locked -p pqvcs-build-firewall --all-targets --features provenance -- -D warnings || local_fg_rc=$?; fi

wait "$local_static_pid" || true
local_static_pid=""

local_static_bg_rc=0
if [[ -z "$compile_only" ]]; then
    flush_bg_step "cargo fmt --check" "$local_static_tmp/fmt" || local_static_bg_rc=$?
    flush_bg_step "legacy naming guard" "$local_static_tmp/legacy_names" || local_static_bg_rc=$?
    flush_bg_step "no #[path] attributes" "$local_static_tmp/no_path_attrs" || local_static_bg_rc=$?
    flush_bg_step "file-size ratchet" "$local_static_tmp/file_size_ratchet" || local_static_bg_rc=$?
    flush_bg_step "visibility ratchet" "$local_static_tmp/visibility_ratchet" || local_static_bg_rc=$?
fi
flush_bg_step "wildcard re-export check" "$local_static_tmp/wildcard_reexports" || local_static_bg_rc=$?
flush_bg_step "python import hygiene check" "$local_static_tmp/python_imports" || local_static_bg_rc=$?
flush_bg_step "CLI mldsa-context cfg guard" "$local_static_tmp/cli_mldsa_cfg" || local_static_bg_rc=$?
flush_bg_step "archive binary allowlist" "$local_static_tmp/archive_bin_allowlist" || local_static_bg_rc=$?
flush_bg_step "locked dependency qualification and build firewall" "$local_static_tmp/firewall" || local_static_bg_rc=$?
if [[ -z "$compile_only" ]]; then
    flush_bg_step "cargo deny check" "$local_static_tmp/deny" || local_static_bg_rc=$?
fi

if [[ "$local_fg_rc" -ne 0 ]]; then exit "$local_fg_rc"; fi
if [[ "$local_static_bg_rc" -ne 0 ]]; then exit "$local_static_bg_rc"; fi
# The interim build reruns only the tests whose behavior depends on the active
# signature build (issue #20, .kiro/steering/rust-kernel.md): those under a
# module named `backend_tests` (unit tests) or `backend_*` (modules of
# tests/integration/main.rs). Both runners match `backend_` anywhere in the
# test's path.
if command -v cargo-nextest >/dev/null 2>&1; then
    if [[ -n "$compile_only" ]]; then
        step "cargo nextest run (compile only)" "${nextest[@]}" --workspace ${feature_args[@]+"${feature_args[@]}"}
        step "cargo nextest run (compile only, no default features)" "${nextest[@]}" "${interim[@]}" --lib --test integration --test unit_backend --test backend_integration -E 'test(backend_)'
        step "cargo nextest run (compile only, fault-injection)" "${nextest[@]}" -p pqvcs-cli-core -p pqvcs-cli --features fault-injection --lib --test fault_integration -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)'
        step "cargo nextest run (compile only, pqvcs-sign https-transport)" "${nextest[@]}" -p pqvcs-sign --features https-transport --lib --test integration
        step "cargo nextest run (compile only, pqvcs-build-firewall provenance)" "${nextest[@]}" -p pqvcs-build-firewall --features provenance --test integration -E 'test(at_c20_provenance) | test(provenance_bounded_reads)'
    else
        # Extra caller-selected features are outside the canonical qualification matrix.
        if [[ ${#feature_args[@]} -gt 0 ]]; then
            e5_adapter_args=(--workspace-build)
            if [[ -n "${CI:-}" ]]; then
                e5_adapter_args+=(--profile ci)
            fi
            e5_exclude=(
                --exclude pqvcs-server-admission
                --exclude pqvcs-server-concealment
                --exclude pqvcs-server-foundation
                --exclude pqvcs-server-governance
                --exclude pqvcs-server-hosted
                --exclude pqvcs-server-identity
                --exclude pqvcs-server-ops
                --exclude pqvcs-server-proofs
                --exclude pqvcs-server-qualification
            )
            step_tests "cargo nextest run (extra features)" "${nextest[@]}" --workspace "${e5_exclude[@]}" ${feature_args[@]+"${feature_args[@]}"}
            step "E5 qualified-test execution comparison" cargo run -q --locked -p pqvcs-e5-test-adapter -- "${e5_adapter_args[@]}" ${feature_args[@]+"${feature_args[@]}"}
            step "cargo test --doc" run_doctests
            # The adapter is the execution lane for the canonical default, backend,
            # fault-injection and production-refusal selectors; running those lanes
            # separately would duplicate the full test matrix.
            step "feature qualification exact-selector execution comparison" cargo run -q --locked -p pqvcs-feature-qualification-adapter --
        else
            e5_evidence_dir="${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}"
            e5_evidence_tmp=""
            if [[ -z "$e5_evidence_dir" ]]; then
                e5_evidence_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
                e5_evidence_tmp="$(mktemp -d "${e5_evidence_tmp_base%/}/ord-e5-evidence-XXXXXX")"
                e5_evidence_dir="$e5_evidence_tmp"
            fi
            # The adapter is the execution lane for the canonical default, backend,
            # fault-injection and production-refusal selectors; reuse its captured
            # DefaultWorkspace streams for E5 verification instead of running the
            # nine pqvcs-server-* suites twice.
            step "feature qualification exact-selector execution comparison" env PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR="$e5_evidence_dir" cargo run -q --locked -p pqvcs-feature-qualification-adapter --
            step "E5 qualified-test execution comparison" cargo run -q --locked -p pqvcs-e5-test-adapter -- --from-evidence "$e5_evidence_dir/default-workspace-list.json" "$e5_evidence_dir/default-workspace-execution.jsonl"
            if [[ -n "$e5_evidence_tmp" ]]; then
                rm -rf "$e5_evidence_tmp"
                e5_evidence_tmp=""
            fi
            step "cargo test --doc" run_doctests
        fi
        step_tests "cargo nextest run (pqvcs-sign https-transport)" "${nextest[@]}" -p pqvcs-sign --features https-transport --lib --test integration
        step_tests "cargo nextest run (pqvcs-build-firewall provenance)" "${nextest[@]}" -p pqvcs-build-firewall --features provenance --test integration -E 'test(at_c20_provenance) | test(provenance_bounded_reads)'
        if [[ -n "${EVIDENCE_GATE_ARTIFACTS:-}" ]]; then
            step "evidence-only gate artifact validation" bash scripts/evidence-gate.sh "$EVIDENCE_GATE_ARTIFACTS"
        fi
    fi
elif [[ -n "$compile_only" ]]; then
    step "cargo test --no-run" cargo test --locked --no-run --workspace ${feature_args[@]+"${feature_args[@]}"}
    step "cargo test --no-run (no default features)" cargo test --locked --no-run "${interim[@]}" --lib --test integration --test unit_backend --test backend_integration
    step "cargo test --no-run (fault-injection)" cargo test --locked --no-run -p pqvcs-cli-core -p pqvcs-cli --features fault-injection --lib --test fault_integration
    step "cargo test --no-run (pqvcs-sign https-transport)" cargo test --locked --no-run -p pqvcs-sign --features https-transport --lib --test integration
    step "cargo test --no-run (pqvcs-build-firewall provenance)" cargo test --locked --no-run -p pqvcs-build-firewall --features provenance --test integration
else
    printf '\033[33m==> cargo-nextest not found; falling back to cargo test\033[0m\n'
    step_tests "cargo test" cargo test --locked --workspace ${feature_args[@]+"${feature_args[@]}"}
    step_tests "cargo test (no default features, backend_ tests)" cargo test --locked "${interim[@]}" --lib --test integration --test unit_backend --test backend_integration backend_
    step_tests "cargo test (checkout, bridge and export fault injection)" cargo test --locked -p pqvcs-cli --features fault-injection --test fault_integration -- prop_checkout_safety backend_prop_git_crash export_fault_env
    step_tests "cargo test (pqvcs-sign https-transport)" cargo test --locked -p pqvcs-sign --features https-transport --lib --test integration
    step_tests "cargo test (pqvcs-build-firewall provenance)" cargo test --locked -p pqvcs-build-firewall --features provenance --test integration -- at_c20_provenance provenance_bounded_reads
fi
if [[ -n "$compile_only" ]]; then
    step "cargo test --doc (compile only)" run_doctests -- --list
    exit 0
fi
local_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
local_tmp="$(mktemp -d "${local_tmp_base%/}/ord-local-tail-XXXXXX")"

local_tail_jobs="$(bg_job_limit)"
bg_pool_pids=()
bg_pool_launch "$local_tail_jobs" "$local_tmp/automation_tests" "$python" scripts/automation/run_tests.py -j "$local_tail_jobs"
bg_pool_launch "$local_tail_jobs" "$local_tmp/m9_corpus" "$python" -m unittest discover -s docs/m9 -p 'test_*.py'
bg_pool_launch "$local_tail_jobs" "$local_tmp/check_fmt_tests" env ORD_CARGO_METADATA_PATH="$local_static_metadata_json" ORD_FMT_PARITY_RECEIPT="$local_static_fmt_receipt" "$python" -m unittest scripts/test_check_fmt.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/artifact_schemas" "$python" -m unittest scripts/test_artifact_schemas.py scripts/test_artifact_schemas_batch.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/experiment2" bash scripts/experiment-2/selftest.sh
bg_pool_launch "$local_tail_jobs" "$local_tmp/conformance_m8_binary" run_m8_binary_conformance_suite
bg_pool_launch "$local_tail_jobs" "$local_tmp/conformance_m8_static" run_m8_static_conformance_suites
for suite in m4 m5 m6 m7; do bg_pool_launch "$local_tail_jobs" "$local_tmp/conformance_$suite" "$python" -m unittest discover -s "docs/$suite" -p 'test_*.py'; done
bg_pool_launch "$local_tail_jobs" "$local_tmp/m8_lab" "$python" -m unittest discover -s scripts/m8-lab -p 'test_*.py'
bg_pool_launch "$local_tail_jobs" "$local_tmp/wire_m4" "$python" docs/m4/gen_wire_table.py --check
bg_pool_launch "$local_tail_jobs" "$local_tmp/wire_m7" "$python" docs/m7/gen_wire_table.py --check
bg_pool_launch "$local_tail_jobs" "$local_tmp/cli_docs" "$python" scripts/check-cli-docs-coverage.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/snapshot_drift" "$python" scripts/automation/stitch_snapshot.py check
bg_pool_launch "$local_tail_jobs" "$local_tmp/doc_honesty" "$python" -m unittest discover -s scripts -p 'test_doc_honesty.py'
bg_pool_launch "$local_tail_jobs" "$local_tmp/prototype_audit" "$python" docs/prototypes/prototype_audit.py --json
bg_pool_launch "$local_tail_jobs" "$local_tmp/prototype_audit_tests" "$python" -m unittest docs/prototypes/test_prototype_audit.py
bg_pool_wait_all

local_tail_rc=0
flush_bg_step "M4 wire table check" "$local_tmp/wire_m4" || local_tail_rc=$?
flush_bg_step "M7 wire table check" "$local_tmp/wire_m7" || local_tail_rc=$?
for suite in m4 m5 m6 m7; do
    flush_bg_step "conformance suites (docs/$suite)" "$local_tmp/conformance_$suite" || local_tail_rc=$?
done
flush_bg_step "conformance suites (docs/m8 static)" "$local_tmp/conformance_m8_static" || local_tail_rc=$?
flush_bg_step "conformance suites (docs/m8 binary)" "$local_tmp/conformance_m8_binary" || local_tail_rc=$?
flush_bg_step "CLI user-guide documentation coverage" "$local_tmp/cli_docs" || local_tail_rc=$?
flush_bg_step "M8 lab harness unit tests" "$local_tmp/m8_lab" || local_tail_rc=$?
flush_bg_step "M9 corpus, schema and byte-identical tests" "$local_tmp/m9_corpus" || local_tail_rc=$?
flush_bg_step "automation and snapshot contract tests" "$local_tmp/automation_tests" || local_tail_rc=$?
flush_bg_step "context doc and snapshot drift check" "$local_tmp/snapshot_drift" || local_tail_rc=$?
flush_bg_step "artifact JSON Schema validation" "$local_tmp/artifact_schemas" || local_tail_rc=$?
flush_bg_step "parallel rustfmt helper unit tests" "$local_tmp/check_fmt_tests" || local_tail_rc=$?
flush_bg_step "documentation honesty check" "$local_tmp/doc_honesty" || local_tail_rc=$?
flush_bg_step "prototype suite audit" "$local_tmp/prototype_audit" || local_tail_rc=$?
flush_bg_step "prototype audit unit tests" "$local_tmp/prototype_audit_tests" || local_tail_rc=$?
flush_bg_step "experiment-2 harness self-test" "$local_tmp/experiment2" || local_tail_rc=$?

cleanup_local_run
trap - EXIT INT TERM
if [[ "$local_tail_rc" -ne 0 ]]; then
    exit "$local_tail_rc"
fi
run_onramp_action_tests

printf '\033[32mAll checks passed.\033[0m\n'
