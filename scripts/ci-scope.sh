#!/usr/bin/env bash
# Path-scoping classifier shared by GitHub Actions and local Git hooks.
# Decides whether changed files can affect Rust checks (rust), dependency /
# build-firewall / policy checks (deps), GitHub Actions workflows/actions
# (actions), action SHA pin validation (action_pins), automation / hook
# scripts (automation), the M8 local lab harness (m8_lab), CI cache-pruning
# workflows/scripts (cache_pruning), the actions/sign composite smoke test
# (sign_action), the actions/verify-proof composite smoke test
# (verify_proof_action), the isolated Sentry telemetry sidecar
# (sentry_sidecar), or Pulumi TypeScript packages (pulumi). Fails open when
# the diff cannot be read or classified so a checkout or history problem never
# becomes a silent skipped check.
#
# Modes:
#   scripts/ci-scope.sh [--mode check|codeql]
#                                       GitHub Actions mode (writes rust=<bool>,
#                                       linux_rust=<bool>, windows_rust=<bool>,
#                                       macos_rust=<bool>, static_scripts=<bool>,
#                                       conformance_static=<bool>,
#                                       docs_static=<bool>,
#                                       prototype_browser=<bool>, actions=<bool>,
#                                       automation=<bool>, m8_lab=<bool>,
#                                       cache_pruning=<bool>,
#                                       sign_action=<bool>,
#                                       verify_proof_action=<bool>,
#                                       sentry_sidecar=<bool>, pulumi=<bool>,
#                                       tier=<tier>, and
#                                       affected_crates=<csv> to GITHUB_OUTPUT;
#                                       in check mode, deps=true promotes rust=true,
#                                       linux_rust=true, windows_rust=true, and
#                                       macos_rust=true
#                                       so policy checks run, binary_replay=true
#                                       promotes rust=true, linux_rust=true, and
#                                       windows_rust=true so E5 binary replay runs,
#                                       and fault, no_default,
#                                       e5, doctest, linux_secondary_lanes, and
#                                       windows_secondary_lanes are also emitted)
#   scripts/ci-scope.sh [--mode check|codeql] --classify-stdin
#                                       Reads newline-delimited paths from stdin and prints
#                                       rust=<bool>, linux_rust=<bool>, windows_rust=<bool>,
#                                       macos_rust=<bool>, static_scripts=<bool>,
#                                       conformance_static=<bool>,
#                                       docs_static=<bool>,
#                                       prototype_browser=<bool>, binary_replay=<bool>,
#                                       deps=<bool>, actions=<bool>, action_pins=<bool>,
#                                       automation=<bool>, m8_lab=<bool>,
#                                       cache_pruning=<bool>, sign_action=<bool>,
#                                       verify_proof_action=<bool>,
#                                       sentry_sidecar=<bool>, pulumi=<bool>,
#                                       tier=<tier>, and affected_crates=<csv> to stdout.
set -euo pipefail

is_zero_oid() {
    case "${1:-}" in
        ""|*[!0]*) return 1 ;;
        *) return 0 ;;
    esac
}

tier_rank() {
    case "$1" in
        docs) _tier_rank=0 ;;
        automation) _tier_rank=1 ;;
        milestone-python) _tier_rank=2 ;;
        tests-only) _tier_rank=3 ;;
        crate-local) _tier_rank=4 ;;
        high-risk-core) _tier_rank=5 ;;
        *) _tier_rank=5 ;;
    esac
}

promote_tier() {
    local candidate="$1"
    local candidate_rank current_rank
    tier_rank "$candidate"
    candidate_rank="$_tier_rank"
    tier_rank "$tier"
    current_rank="$_tier_rank"
    if (( candidate_rank > current_rank )); then
        tier="$candidate"
    fi
}

classify_paths() {
    local changed="$1"
    rust=true
    linux_rust=true
    windows_rust=true
    macos_rust=true
    macos_specific=true
    static_scripts=true
    conformance_static=true
    docs_static=true
    prototype_browser=true
    binary_replay=true
    deps=true
    actions=true
    action_pins=true
    automation=true
    m8_lab=true
    cache_pruning=true
    sign_action=true
    verify_proof_action=true
    sentry_sidecar=true
    pulumi=true
    tier=high-risk-core
    affected_crates=""

    if [[ -z "$changed" ]]; then
        return 0
    fi

    local saw_path=false
    local crates_list=""
    local first_crate=""
    local multi_crates=false
    rust=false
    linux_rust=false
    windows_rust=false
    macos_rust=false
    macos_specific=false
    static_scripts=false
    conformance_static=false
    docs_static=false
    prototype_browser=false
    binary_replay=false
    deps=false
    actions=false
    action_pins=false
    automation=false
    m8_lab=false
    cache_pruning=false
    sign_action=false
    verify_proof_action=false
    sentry_sidecar=false
    pulumi=false
    tier=docs
    while IFS= read -r path; do
        path="${path%$'\r'}"
        [[ -z "${path//[[:space:]]/}" ]] && continue
        saw_path=true
        local path_automation=false
        local path_static_script=false
        local path_rust=false
        local path_deps=false
        case "$path" in
            .github/workflows/*|.github/actions/*|actions/*)
                actions=true
                ;;
        esac
        case "$path" in
            .github/workflows/*|.github/actions/*|actions/*/action.yml|actions/*/action.yaml|scripts/check-action-pins.py|scripts/check_action_pins.py)
                action_pins=true
                ;;
        esac
        case "$path" in
            scripts/automation/*|scripts/ci-runner/*|scripts/ci_runner_staleness.py|Dockerfile|.githooks/*|scripts/check.sh|scripts/check.ps1|.config/linux-shard-weights.json|.config/windows-shard-weights.json|scripts/update-windows-shard-weights.py|scripts/update_windows_shard_weights.py|scripts/ci-scope.sh|scripts/ci-scope-graph.py|scripts/ci_scope_graph.py|scripts/sccache-probe.sh|scripts/sccache-probe.ps1|scripts/aws-lc-prefix.py|scripts/aws_lc_prefix.py|scripts/guard_git.py|scripts/privacy-guard.py|scripts/privacy_guard.py|scripts/naming-guard.py|scripts/naming_guard.py|scripts/naming-guard-baseline.json|scripts/prune-gha-target-caches.py|scripts/prune_gha_target_caches.py|scripts/prune-target-cache.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|scripts/diff-pe-summary.py|scripts/diff_pe_summary.py|scripts/cargo-env.sh|scripts/check-action-pins.py|scripts/check_action_pins.py|scripts/check-cli-docs-coverage.py|scripts/check_cli_docs_coverage.py|scripts/check-cli-mldsa-cfg.py|scripts/check_cli_mldsa_cfg.py|scripts/check-file-size-ratchet.py|scripts/check_file_size_ratchet.py|scripts/file-size-ratchet-baseline.json|scripts/check-visibility-ratchet.py|scripts/check_visibility_ratchet.py|scripts/visibility-ratchet-baseline.json|scripts/check-no-path-attrs.py|scripts/check_no_path_attrs.py|scripts/check-wildcard-reexports.py|scripts/check_wildcard_reexports.py|scripts/install-ord.sh|scripts/install-ord.ps1|scripts/generate-firewall-graph.py|scripts/generate_firewall_graph.py|scripts/stitch_loop_sync.py|.mergify.yml|.github/workflows/check.yml|.github/workflows/gitleaks.yml|.github/workflows/privacy-guard.yml|.github/workflows/codeql.yml|.github/workflows/repro.yml|.github/workflows/bencher.yml|.github/workflows/ruleset-drift.yml|.github/workflows/stitch-loop-sync.yml|.github/workflows/storefront-drift.yml|.github/codeql/codeql-config.yml|.github/hooks/entire.json|.agents/hooks.json|.claude/settings.json|.factory/settings.json|.cursor/hooks.json|.ignore|.spannercgignore|infra/pulumi/esc/ordinality-dev.yaml|actions/setup-rust-toolchain/action.yml|actions/cargo-registry-cache/action.yml|actions/configure-windows-lld-link/action.yml|actions/export-gha-cache-env/*|.cargo/config.toml|Cargo.toml|AGENTS.md|CLAUDE.md|CODE_OF_CONDUCT.md|.entire/stream-guide.md|.entire/agent-guide.md|docs/agent-context/*)
                automation=true
                path_automation=true
                ;;
        esac
        case "$path" in
            scripts/m8_lab/*)
                m8_lab=true
                ;;
        esac
        case "$path" in
            .github/workflows/check.yml|scripts/check.ps1|scripts/check.sh|scripts/prune-target-cache.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|scripts/prune-gha-target-caches.py|scripts/prune_gha_target_caches.py)
                cache_pruning=true
                ;;
        esac
        case "$path" in
            scripts/check_fmt.py|scripts/test_check_fmt.py|scripts/naming-guard.py|scripts/naming_guard.py|scripts/naming-guard-baseline.json|scripts/check-no-path-attrs.py|scripts/check_no_path_attrs.py|scripts/check-wildcard-reexports.py|scripts/check_wildcard_reexports.py|scripts/test_check_wildcard_reexports.py|scripts/check-python-imports.py|scripts/check_python_imports.py|scripts/test_check_python_imports.py|scripts/check-cli-mldsa-cfg.py|scripts/check_cli_mldsa_cfg.py|scripts/check-file-size-ratchet.py|scripts/check_file_size_ratchet.py|scripts/file-size-ratchet-baseline.json|scripts/check-visibility-ratchet.py|scripts/check_visibility_ratchet.py|scripts/visibility-ratchet-baseline.json|scripts/check-cli-docs-coverage.py|scripts/check_cli_docs_coverage.py|scripts/prune-target-cache.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|scripts/test_artifact_schemas.py|scripts/test_artifact_schemas_batch.py|scripts/validate_artifact_schemas.py|scripts/test_doc_honesty.py)
                static_scripts=true
                path_static_script=true
                ;;
        esac
        case "$path" in
            docs/m8/test_qualification_cases.py|docs/m7/protected_journey_evidence.py|scripts/m8-check.py|scripts/m8_check.py|scripts/m8_replay.py) ;;
            docs/m4/*|docs/m5/*|docs/m6/*|docs/m7/*|docs/m8/*|docs/m9/*|docs/prototypes/*|scripts/m5-*|scripts/m6-*|scripts/m7-*|scripts/m7_*|scripts/m8-*|scripts/m8_*|scripts/qualify_common.py)
                conformance_static=true
                ;;
        esac
        case "$path" in
            *.md|docs/*|sidecars/*|.github/ISSUE_TEMPLATE/*|crates/pqvcs-cli/src/cli.rs|scripts/test_doc_honesty.py|scripts/check-cli-docs-coverage.py|scripts/check_cli_docs_coverage.py|docs/prototypes/prototype_audit.py)
                docs_static=true
                ;;
        esac
        case "$path" in
            docs/prototypes/*|.github/workflows/check.yml)
                prototype_browser=true
                ;;
        esac
        if [[ "$mode" == "codeql" ]]; then
            case "$path" in
                .github/workflows/codeql.yml)
                    linux_rust=true
                    windows_rust=true
                    macos_rust=true
                    path_rust=true
                    actions=true
                    ;;
                .github/codeql/*)
                    linux_rust=true
                    windows_rust=true
                    macos_rust=true
                    path_rust=true
                    ;;
                scripts/*.rs|scripts/Cargo.toml|scripts/*/Cargo.toml|scripts/Cargo.lock|scripts/*/Cargo.lock)
                    linux_rust=true
                    windows_rust=true
                    macos_rust=true
                    path_rust=true
                    ;;
                .github/workflows/*|.github/actions/*|.github/ISSUE_TEMPLATE/*|.github/badges/*|actions/*|docs/*|examples/ci/*|*.md|.kiro/*|.agents/*|.claude/*|.codex/*|.cursor/*|.factory/*|.opencode/*|.pi/*|.entire/*|infra/pulumi/*|deploy/appliance/*|packaging/homebrew/*|pyproject.toml|Dockerfile|.dockerignore|.devcontainer/*|scripts/*|LICENSE*|NOTICE|.gitignore|.ignore|.spannercgignore|.mergify.yml) ;;
                crates/pqvcs-server-sim/*|crates/pqvcs-bench/*|crates/pqvcs-e5-test-adapter/*|crates/pqvcs-feature-qualification-adapter/*|crates/pqvcs-nextest-adapter-common/*|crates/pqvcs-evidence-gate-adapter/*) ;;
                *)
                    if [[ ! "$path" =~ ^crates/[^/]+/tests/ ]]; then
                        linux_rust=true
                        windows_rust=true
                        macos_rust=true
                        path_rust=true
                    fi
                    ;;
            esac
        else
            case "$path" in
                .github/workflows/check.yml)
                    linux_rust=true
                    windows_rust=true
                    macos_rust=true
                    path_rust=true
                    ;;
                docs/m8/test_qualification_cases.py|docs/m7/protected_journey_evidence.py|scripts/m8-check.py|scripts/m8_check.py|scripts/m8_replay.py)
                    binary_replay=true
                    ;;
                docs/onramp/format.md)
                    linux_rust=true
                    path_rust=true
                    ;;
                artifacts/*/*.schema.json)
                    linux_rust=true
                    windows_rust=true
                    macos_rust=true
                    path_rust=true
                    ;;
                scripts/onramp-action-test.sh)
                    linux_rust=true
                    macos_rust=true
                    macos_specific=true
                    path_rust=true
                    ;;
                scripts/check.sh|scripts/cargo-env.sh|scripts/sccache-probe.sh|.config/linux-shard-weights.json)
                    linux_rust=true
                    path_rust=true
                    ;;
                scripts/aws-lc-prefix.py|scripts/aws_lc_prefix.py)
                    linux_rust=true
                    windows_rust=true
                    path_rust=true
                    ;;
                scripts/check.ps1|scripts/sccache-probe.ps1|.config/windows-shard-weights.json|actions/configure-windows-lld-link/action.yml)
                    windows_rust=true
                    path_rust=true
                    ;;
                sidecars/sentry-telemetry/*)
                    sentry_sidecar=true
                    ;;
                scripts/check_fmt.py|scripts/test_check_fmt.py|scripts/naming-guard.py|scripts/naming_guard.py|scripts/naming-guard-baseline.json|scripts/check-no-path-attrs.py|scripts/check_no_path_attrs.py|scripts/check-wildcard-reexports.py|scripts/check_wildcard_reexports.py|scripts/test_check_wildcard_reexports.py|scripts/check-python-imports.py|scripts/check_python_imports.py|scripts/test_check_python_imports.py|scripts/check-cli-mldsa-cfg.py|scripts/check_cli_mldsa_cfg.py|scripts/check-file-size-ratchet.py|scripts/check_file_size_ratchet.py|scripts/file-size-ratchet-baseline.json|scripts/check-visibility-ratchet.py|scripts/check_visibility_ratchet.py|scripts/visibility-ratchet-baseline.json|scripts/check-cli-docs-coverage.py|scripts/check_cli_docs_coverage.py|scripts/prune-target-cache.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|scripts/test_artifact_schemas.py|scripts/test_artifact_schemas_batch.py|scripts/validate_artifact_schemas.py|scripts/test_doc_honesty.py) ;;
                .github/workflows/*|.github/dependabot.yml|.github/hooks/*|.github/codeql/*|.github/ISSUE_TEMPLATE/*|.github/badges/*|.githooks/*|.gitleaks.toml|docs/*|*.md|.kiro/*|.agents/*|.claude/*|.codex/*|.cursor/*|.factory/*|.opencode/*|.pi/*|.entire/*|infra/pulumi/*|deploy/appliance/*|packaging/homebrew/*|pyproject.toml|Dockerfile|.dockerignore|.devcontainer/*|scripts/automation/*|scripts/ci-runner/*|scripts/ci_runner_staleness.py|scripts/m8_lab/*|LICENSE*|NOTICE|.gitignore|.ignore|.spannercgignore|.mergify.yml|\
                scripts/__init__.py|scripts/ci-scope.sh|scripts/ci-scope-graph.py|scripts/ci_scope_graph.py|scripts/guard_git.py|scripts/privacy-guard.py|scripts/privacy_guard.py|scripts/check-action-pins.py|scripts/check_action_pins.py|scripts/diff-pe-summary.py|scripts/diff_pe_summary.py|scripts/fetch-release-binary.sh|scripts/install-hooks.*|scripts/install-ord.sh|scripts/install-ord.ps1|scripts/prune-gha-target-caches.py|scripts/prune_gha_target_caches.py|scripts/render-homebrew-formula.py|scripts/render_homebrew_formula.py|scripts/stitch_loop_sync.py|scripts/test_preview_release.py|scripts/test_release_distribution.py|scripts/update-windows-shard-weights.py|scripts/update_windows_shard_weights.py|\
                scripts/m5-*|scripts/m6-*|scripts/m7-*|scripts/m7_*|scripts/m8-*|scripts/m8_*|scripts/qualify_common.py|\
                scripts/experiment-2*|scripts/evidence-gate.*|scripts/final-unresolved-items-register.*|scripts/independent-acceptance.*|scripts/public-release-gate.*|scripts/repro-record.ps1|scripts/update-third-party-notice.py|scripts/update_third_party_notice.py|scripts/verifier-admission-checkpoint.*|\
                examples/ci/*|actions/compare-repro-records/*|actions/fetch-preview-binary.sh|actions/sign/*|actions/verify-proof/*|deny.toml|supply-chain/*) ;;
                *)
                    linux_rust=true
                    windows_rust=true
                    macos_rust=true
                    path_rust=true
                    ;;
            esac
        fi
        case "$path" in
            sidecars/sentry-telemetry/Cargo.toml|sidecars/sentry-telemetry/Cargo.lock) ;;
            Cargo.toml|*/Cargo.toml|Cargo.lock|*/Cargo.lock|deny.toml|supply-chain/*|crates/pqvcs-build-firewall/*|rust-toolchain.toml|.cargo/*|.github/workflows/check.yml)
                deps=true
                path_deps=true
                ;;
        esac
        case "$path" in
            actions/sign/*|actions/fetch-preview-binary.sh|crates/pqvcs-sign/*|Cargo.toml|Cargo.lock|rust-toolchain.toml|actions/setup-rust-toolchain/*)
                sign_action=true
                ;;
        esac
        case "$path" in
            crates/pqvcs-cli/tests/*|crates/pqvcs-cli/benches/*|crates/pqvcs-cli/examples/*) ;;
            actions/verify-proof/*|actions/fetch-preview-binary.sh|crates/pqvcs-cli/*|Cargo.toml|Cargo.lock|rust-toolchain.toml|actions/setup-rust-toolchain/*)
                verify_proof_action=true
                ;;
        esac
        case "$path" in
            sidecars/sentry-telemetry/*|rust-toolchain.toml|.github/workflows/check.yml)
                sentry_sidecar=true
                ;;
        esac
        case "$path" in
            infra/pulumi/*|.github/workflows/check.yml)
                pulumi=true
                ;;
        esac

        local crate_name=""
        if [[ "$path" =~ ^crates/([^/]+)/ ]]; then
            crate_name="${BASH_REMATCH[1]}"
        else
            case "$path" in
                docs/onramp/format.md)
                    crate_name="pqvcs-sign"
                    ;;
                artifacts/*/*.schema.json)
                    crate_name="pqvcs-evidence-gate-adapter"
                    ;;
            esac
        fi
        if [[ -n "$crate_name" ]]; then
            if [[ -z "$first_crate" ]]; then
                first_crate="$crate_name"
            elif [[ "$crate_name" != "$first_crate" ]]; then
                multi_crates=true
            fi
            crates_list+="${crate_name}"$'\n'
        fi

        if [[ "$path_deps" == true ]]; then
            promote_tier "high-risk-core"
        elif [[ "$path" =~ ^crates/[^/]+/(tests|benches|examples)/ ]]; then
            promote_tier "tests-only"
        elif [[ "$path" =~ ^crates/(pqvcs-crypto|pqvcs-kernel|pqvcs-keystore|pqvcs-wire|pqvcs-wire-proofs|pqvcs-server-(admission|concealment|core|foundation|governance|hosted|identity|ops|proofs)|pqvcs-sync)/ ]]; then
            promote_tier "high-risk-core"
        elif [[ "$path" =~ ^crates/[^/]+/ ]]; then
            promote_tier "crate-local"
        elif [[ "$path" == scripts/m[4-8]* || "$path" == scripts/qualify_common.py || ( "$path" == docs/m[4-9]/* && "$path" == *.py ) || "$path" == docs/prototypes/* ]]; then
            promote_tier "milestone-python"
        elif [[ "$path_automation" == true || "$path_static_script" == true ]]; then
            promote_tier "automation"
        elif [[ "$path_rust" == true ]]; then
            promote_tier "high-risk-core"
        else
            promote_tier "docs"
        fi
    done <<< "$changed"

    if [[ "$linux_rust" == true || "$windows_rust" == true || "$macos_rust" == true ]]; then
        rust=true
    fi

    if [[ -n "$first_crate" ]]; then
        if [[ "$multi_crates" == true ]]; then
            affected_crates="$(printf '%s' "$crates_list" | sort -u | paste -sd, -)"
        else
            affected_crates="$first_crate"
        fi
    fi

    if [[ "$saw_path" != true ]]; then
        rust=true
        linux_rust=true
        windows_rust=true
        macos_rust=true
        macos_specific=true
        static_scripts=true
        conformance_static=true
        docs_static=true
        prototype_browser=true
        binary_replay=true
        deps=true
        actions=true
        action_pins=true
        automation=true
        m8_lab=true
        cache_pruning=true
        sign_action=true
        verify_proof_action=true
        sentry_sidecar=true
        pulumi=true
        tier=high-risk-core
        affected_crates=""
    fi
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
    return 0
fi

mode="${SCOPE_MODE:-check}"
classify_stdin=false

usage() {
    printf 'Usage: %s [--mode check|codeql] [--classify-stdin]\n' "$0" >&2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --classify-stdin)
            classify_stdin=true
            shift
            ;;
        --mode)
            if [[ $# -lt 2 ]]; then
                usage
                exit 2
            fi
            mode="$2"
            shift 2
            ;;
        --mode=*)
            mode="${1#--mode=}"
            shift
            ;;
        *)
            usage
            exit 2
            ;;
    esac
done

case "$mode" in
    check|codeql) ;;
    *)
        usage
        exit 2
        ;;
esac

if [[ "$classify_stdin" == true ]]; then
    if input="$(cat)"; then
        classify_paths "$input"
    else
        rust=true
        linux_rust=true
        windows_rust=true
        macos_rust=true
        macos_specific=true
        static_scripts=true
        conformance_static=true
        docs_static=true
        prototype_browser=true
        binary_replay=true
        deps=true
        actions=true
        action_pins=true
        automation=true
        m8_lab=true
        cache_pruning=true
        sign_action=true
        verify_proof_action=true
        sentry_sidecar=true
        pulumi=true
        tier=high-risk-core
        affected_crates=""
    fi
    printf 'rust=%s\nlinux_rust=%s\nwindows_rust=%s\nmacos_rust=%s\nmacos_specific=%s\nstatic_scripts=%s\nconformance_static=%s\ndocs_static=%s\nprototype_browser=%s\nbinary_replay=%s\ndeps=%s\nactions=%s\naction_pins=%s\nautomation=%s\nm8_lab=%s\ncache_pruning=%s\nsign_action=%s\nverify_proof_action=%s\nsentry_sidecar=%s\npulumi=%s\ntier=%s\naffected_crates=%s\n' \
        "$rust" "$linux_rust" "$windows_rust" "$macos_rust" "$macos_specific" "$static_scripts" "$conformance_static" "$docs_static" "$prototype_browser" "$binary_replay" "$deps" "$actions" "$action_pins" "$automation" "$m8_lab" "$cache_pruning" "$sign_action" "$verify_proof_action" "$sentry_sidecar" "$pulumi" "$tier" "$affected_crates"
    exit 0
fi

is_valid_oid() {
    case "${1:-}" in
        ""|*[!0-9a-fA-F]*) return 1 ;;
    esac
    [[ ${#1} -eq 40 || ${#1} -eq 64 ]]
}

reset_forced_scope_flags() {
    force_rust=false
    force_linux_rust=false
    force_windows_rust=false
    force_macos_rust=false
    force_static_scripts=false
    force_conformance_static=false
    force_docs_static=false
    force_prototype_browser=false
    force_actions=false
    force_automation=false
    force_m8_lab=false
    force_cache_pruning=false
    force_sign_action=false
    force_verify_proof_action=false
    force_sentry_sidecar=false
    force_pulumi=false
    force_fault=false
    force_no_default=false
    force_e5=false
    force_doctest=false
    saw_linux_leaf_failure=false
    saw_linux_gate_failure=false
    saw_windows_leaf_failure=false
    saw_windows_gate_failure=false
    saw_codeql_leaf_failure=false
    saw_codeql_gate_failure=false
    saw_mapped_leaf_failure=false
}

map_failed_job_to_flags() {
    local job_name="$1"
    if [[ "$mode" == "codeql" ]]; then
        case "$job_name" in
            "CodeQL (actions)"|analyze_actions)
                force_actions=true
                saw_codeql_leaf_failure=true
                saw_mapped_leaf_failure=true
                return 0
                ;;
            "CodeQL (rust)"|analyze_rust)
                force_rust=true
                force_linux_rust=true
                force_windows_rust=true
                force_macos_rust=true
                saw_codeql_leaf_failure=true
                saw_mapped_leaf_failure=true
                return 0
                ;;
            "CodeQL"|codeql)
                saw_codeql_gate_failure=true
                return 0
                ;;
            "prune caches"|prune_caches)
                force_cache_pruning=true
                saw_mapped_leaf_failure=true
                return 0
                ;;
            *)
                return 1
                ;;
        esac
    fi

    case "$job_name" in
        "check (linux automation)"|linux_automation)
            force_automation=true
            force_m8_lab=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux conformance static)"|linux_conformance_static)
            force_conformance_static=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux prototype browser)"|linux_prototype_browser)
            force_prototype_browser=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux docs static)"|linux_docs_static)
            force_docs_static=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux pulumi)"|linux_pulumi)
            force_pulumi=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux static)"|linux_static)
            force_rust=true
            force_linux_rust=true
            force_static_scripts=true
            force_doctest=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux FaultInjection)")
            force_rust=true
            force_linux_rust=true
            force_fault=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux NoDefaultBackend)")
            force_rust=true
            force_linux_rust=true
            force_no_default=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux E5)"|linux_e5)
            force_rust=true
            force_linux_rust=true
            force_e5=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux build)"|linux_build|"check (linux refusals)"|linux_refusals|"check (linux shard "*|linux_shard)
            force_rust=true
            force_linux_rust=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux sign action)"|linux_sign_action|"check (linux sign action cold runner)"|linux_sign_action_cold)
            force_sign_action=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux verify-proof action)"|linux_verify_proof_action|"check (linux verify-proof action cold runner)"|linux_verify_proof_action_cold)
            force_verify_proof_action=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux sentry sidecar)"|linux_sentry_sidecar)
            force_sentry_sidecar=true
            saw_linux_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (linux)"|linux)
            saw_linux_gate_failure=true
            ;;
        "check (windows static)"|windows_static)
            force_rust=true
            force_windows_rust=true
            force_doctest=true
            saw_windows_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (windows E5)"|windows_e5)
            force_rust=true
            force_windows_rust=true
            force_e5=true
            saw_windows_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (windows FaultTests build)"|"check (windows FaultTests shard "*)
            force_rust=true
            force_windows_rust=true
            force_fault=true
            saw_windows_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (windows NoDefaultTests build)"|"check (windows NoDefaultTests shard "*)
            force_rust=true
            force_windows_rust=true
            force_no_default=true
            saw_windows_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (windows build)"|windows_build|"check (windows shard "*|windows_shard|"check (windows pr core shard "*|windows_pr_core)
            force_rust=true
            force_windows_rust=true
            saw_windows_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (windows sentry sidecar)"|windows_sentry_sidecar)
            force_sentry_sidecar=true
            saw_windows_leaf_failure=true
            saw_mapped_leaf_failure=true
            ;;
        "check (windows)"|windows)
            saw_windows_gate_failure=true
            ;;
        "check (macos apple silicon)"|macos)
            force_rust=true
            force_macos_rust=true
            saw_mapped_leaf_failure=true
            ;;
        "prune target caches"|prune_target_caches|"prune target caches (dry-run)"|prune_target_caches_dry_run)
            force_cache_pruning=true
            saw_mapped_leaf_failure=true
            ;;
        *)
            return 1
            ;;
    esac
    return 0
}

inspect_failed_run_jobs() {
    local repo="$1"
    local failed_run_id="$2"
    local jobs_jq
    jobs_jq='if ((.jobs // []) | length) == 0 or ((.jobs // []) | length) < (.total_count // 0) then "__TRUNCATED_OR_EMPTY__" else (.jobs // [])[] | select((.status // "") != "completed" or (.conclusion != "success" and .conclusion != "skipped" and .conclusion != "neutral")) | .name // "" end'

    local job_lines=""
    if ! job_lines="$(gh api "repos/${repo}/actions/runs/${failed_run_id}/jobs?per_page=100" --jq "$jobs_jq" 2>/dev/null)"; then
        return 2
    fi

    local job_name=""
    while IFS= read -r job_name; do
        job_name="${job_name%$'\r'}"
        [[ -z "$job_name" ]] && continue
        if [[ "$job_name" == "__TRUNCATED_OR_EMPTY__" ]]; then
            return 1
        fi
        if ! map_failed_job_to_flags "$job_name"; then
            return 1
        fi
    done <<< "$job_lines"

    if [[ "$saw_linux_gate_failure" == true && "$saw_linux_leaf_failure" != true ]]; then
        return 1
    fi
    if [[ "$saw_windows_gate_failure" == true && "$saw_windows_leaf_failure" != true ]]; then
        return 1
    fi
    if [[ "$saw_codeql_gate_failure" == true && "$saw_codeql_leaf_failure" != true ]]; then
        return 1
    fi
    if [[ "$saw_mapped_leaf_failure" != true ]]; then
        return 1
    fi
    return 0
}

resolve_main_push_base() {
    local repo="$1"
    local workflow_file="${WORKFLOW_FILE:-}"
    local ref_name="${REF_NAME:-}"
    local run_id="${CURRENT_RUN_ID:-}"

    resolved_base=""
    reset_forced_scope_flags

    if [[ -z "$repo" || -z "$workflow_file" || -z "$ref_name" ]]; then
        return 1
    fi
    if [[ -n "$run_id" && ! "$run_id" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    if ! command -v gh >/dev/null 2>&1; then
        return 1
    fi

    local jq_filter
    jq_filter="((.workflow_runs // []) | map(select(.event != \"pull_request\" and ((.id | tostring) != \"${run_id}\") and ((.head_sha // \"\") != \"\")))) as \$runs | (\$runs[0] // {}) as \$latest | ((\$runs | map(select(.conclusion == \"success\")) | .[0].head_sha) // \"\") as \$green | [(\$latest.id // \"\" | tostring), (\$latest.conclusion // \"\"), (\$latest.head_sha // \"\"), \$green] | join(\"|\")"

    local runs_meta=""
    if ! runs_meta="$(gh api "repos/${repo}/actions/workflows/${workflow_file}/runs?branch=${ref_name}&status=completed&per_page=100" --jq "$jq_filter" 2>/dev/null)"; then
        return 1
    fi
    runs_meta="${runs_meta//$'\r'/}"
    runs_meta="${runs_meta%%$'\n'*}"

    local latest_id="" latest_conclusion="" latest_sha="" green_sha=""
    IFS='|' read -r latest_id latest_conclusion latest_sha green_sha <<< "$runs_meta"

    if [[ "$latest_conclusion" == "failure" && "$latest_id" =~ ^[0-9]+$ && -n "$latest_sha" ]] && ! is_zero_oid "$latest_sha" && is_valid_oid "$latest_sha"; then
        local inspect_rc=0
        inspect_failed_run_jobs "$repo" "$latest_id" || inspect_rc=$?
        if [[ "$inspect_rc" -eq 0 ]]; then
            resolved_base="$latest_sha"
            return 0
        fi
        reset_forced_scope_flags
        if [[ "$inspect_rc" -eq 1 ]]; then
            return 1
        fi
    fi

    if [[ -z "$green_sha" ]] || is_zero_oid "$green_sha" || ! is_valid_oid "$green_sha"; then
        return 1
    fi

    resolved_base="$green_sha"
    return 0
}

treeless_diff_ready() {
    local base_sha="$1"
    local head_sha="$2"
    local event_name="$3"
    if ! git cat-file -e "${base_sha}^{commit}" 2>/dev/null || ! git cat-file -e "${head_sha}^{commit}" 2>/dev/null; then
        return 1
    fi
    if [[ "$event_name" == "pull_request" ]]; then
        git merge-base "$base_sha" "$head_sha" >/dev/null 2>&1
    else
        git merge-base --is-ancestor "$base_sha" "$head_sha" 2>/dev/null
    fi
}

fetch_treeless_diff() {
    local base_sha="$1"
    local head_sha="$2"
    local event_name="$3"

    if ! is_valid_oid "$base_sha" || ! is_valid_oid "$head_sha"; then
        return 1
    fi
    if ! git remote get-url origin >/dev/null 2>&1; then
        return 1
    fi

    if ! GIT_TERMINAL_PROMPT=0 git fetch --quiet --no-tags --filter=blob:none --depth=1 origin "$base_sha" "$head_sha" 2>/dev/null; then
        return 1
    fi

    if ! treeless_diff_ready "$base_sha" "$head_sha" "$event_name"; then
        local deepen
        for deepen in 64 256 1024; do
            if [[ "$(git rev-parse --is-shallow-repository 2>/dev/null || true)" != "true" ]]; then
                break
            fi
            if ! GIT_TERMINAL_PROMPT=0 git fetch --quiet --no-tags --filter=blob:none --deepen="$deepen" origin "$base_sha" "$head_sha" 2>/dev/null; then
                return 1
            fi
            if treeless_diff_ready "$base_sha" "$head_sha" "$event_name"; then
                break
            fi
        done
    fi

    if ! treeless_diff_ready "$base_sha" "$head_sha" "$event_name"; then
        return 1
    fi

    if [[ "$event_name" == "pull_request" ]]; then
        git diff --name-only --no-renames "${base_sha}...${head_sha}" 2>/dev/null
    else
        git diff --name-only --no-renames "${base_sha}..${head_sha}" 2>/dev/null
    fi
}

build_json_array() {
    local first=true
    local item
    printf '['
    for item in "$@"; do
        if [[ "$first" == true ]]; then
            first=false
        else
            printf ','
        fi
        printf '"%s"' "$item"
    done
    printf ']'
}

build_json_raw_array() {
    local first=true
    local item
    printf '['
    for item in "$@"; do
        if [[ "$first" == true ]]; then
            first=false
        else
            printf ','
        fi
        printf '%s' "$item"
    done
    printf ']'
}

rust=true
linux_rust=true
windows_rust=true
macos_rust=true
macos_specific=true
static_scripts=true
conformance_static=true
docs_static=true
prototype_browser=true
binary_replay=true
deps=true
actions=true
automation=true
m8_lab=true
cache_pruning=true
sign_action=true
verify_proof_action=true
sentry_sidecar=true
pulumi=true
tier=high-risk-core
affected_crates=""
changed=""
can_scope_secondary=false
resolved_base=""
reset_forced_scope_flags
if [[ "${EVENT_NAME:-}" == "pull_request" || "${EVENT_NAME:-}" == "push" ]]; then
    can_diff=true
    repo="${GH_REPO:-${GITHUB_REPOSITORY:-}}"

    if [[ -z "${BASE_SHA:-}" || -z "${HEAD_SHA:-}" ]] || is_zero_oid "${BASE_SHA:-}" || is_zero_oid "${HEAD_SHA:-}"; then
        can_diff=false
    fi
    if [[ "${EVENT_NAME:-}" == "push" && "${EVENT_FORCED:-}" == "true" ]]; then
        can_diff=false
    fi

    if [[ "$can_diff" == true && "${EVENT_NAME:-}" == "push" && "${REF_NAME:-}" == "main" ]]; then
        if resolve_main_push_base "$repo"; then
            BASE_SHA="$resolved_base"
        else
            can_diff=false
        fi
    fi

    if [[ "$can_diff" == true && "${EVENT_NAME:-}" == "push" && "$BASE_SHA" == "$HEAD_SHA" ]]; then
        can_diff=false
    fi

    if [[ "$can_diff" == true ]]; then
        if [[ "${EVENT_NAME:-}" == "pull_request" ]]; then
            changed="$(git diff --name-only --no-renames "$BASE_SHA...$HEAD_SHA" 2>/dev/null || true)"
        else
            if ! git cat-file -e "${BASE_SHA}^{commit}" 2>/dev/null; then
                if git remote get-url origin >/dev/null 2>&1; then
                    git fetch --no-tags --filter=blob:none origin "$BASE_SHA" >/dev/null 2>&1 || true
                fi
            fi
            if git cat-file -e "${BASE_SHA}^{commit}" 2>/dev/null && git cat-file -e "${HEAD_SHA}^{commit}" 2>/dev/null; then
                if git merge-base --is-ancestor "$BASE_SHA" "$HEAD_SHA" 2>/dev/null; then
                    changed="$(git diff --name-only --no-renames "$BASE_SHA..$HEAD_SHA" 2>/dev/null || true)"
                elif [[ "$(git rev-parse --is-shallow-repository 2>/dev/null || true)" != "true" ]]; then
                    can_diff=false
                fi
            fi
        fi

        # Secondary fallback when local git history cannot resolve BASE_SHA:
        # Ask GitHub for the comparison between the event's exact base and head commits;
        # unlike the pull-request files endpoint, this cannot drift to a newer head on rerun.
        compare_truncated=false
        if [[ "$can_diff" == true && -z "$changed" ]]; then
            if [[ -n "$repo" ]] && command -v gh >/dev/null 2>&1; then
                if [[ "${EVENT_NAME:-}" == "push" ]]; then
                    compare_jq='if .status == "ahead" then .files[] | [(.filename // ""), (.previous_filename // "")] | @tsv else empty end'
                else
                    compare_jq='.files[] | [(.filename // ""), (.previous_filename // "")] | @tsv'
                fi
                if api_rows="$(gh api "repos/${repo}/compare/${BASE_SHA}...${HEAD_SHA}" --jq "$compare_jq" 2>/dev/null)" && [[ -n "$api_rows" ]]; then
                    file_count="$(printf '%s\n' "$api_rows" | grep -c . || true)"
                    # The compare endpoint truncates its file list at 300 entries.
                    # Fall back to an on-demand treeless git fetch when the ceiling is reached.
                    if [[ "$file_count" -gt 0 && "$file_count" -lt 300 ]]; then
                        changed="$(printf '%s\n' "$api_rows" | tr '\t' '\n')"
                    elif [[ "$file_count" -ge 300 ]]; then
                        compare_truncated=true
                    fi
                fi
            fi
        fi

        if [[ "$can_diff" == true && -z "$changed" && "$compare_truncated" == true ]]; then
            changed="$(fetch_treeless_diff "$BASE_SHA" "$HEAD_SHA" "${EVENT_NAME:-}" || true)"
        fi
    fi

    if [[ -z "$changed" ]]; then
        rust=true
        linux_rust=true
        windows_rust=true
        macos_rust=true
        macos_specific=true
        static_scripts=true
        conformance_static=true
        docs_static=true
        prototype_browser=true
        binary_replay=true
        deps=true
        actions=true
        automation=true
        m8_lab=true
        cache_pruning=true
        sign_action=true
        verify_proof_action=true
        sentry_sidecar=true
        pulumi=true
        tier=high-risk-core
        affected_crates=""
    else
        classify_paths "$changed"
        [[ "$force_rust" == true ]] && rust=true
        [[ "$force_linux_rust" == true ]] && linux_rust=true
        [[ "$force_windows_rust" == true ]] && windows_rust=true
        [[ "$force_macos_rust" == true ]] && macos_rust=true
        [[ "$force_static_scripts" == true ]] && static_scripts=true
        [[ "$force_conformance_static" == true ]] && conformance_static=true
        [[ "$force_docs_static" == true ]] && docs_static=true
        [[ "$force_prototype_browser" == true ]] && prototype_browser=true
        [[ "$force_actions" == true ]] && actions=true
        [[ "$force_automation" == true ]] && automation=true
        [[ "$force_m8_lab" == true ]] && m8_lab=true
        [[ "$force_cache_pruning" == true ]] && cache_pruning=true
        [[ "$force_sign_action" == true ]] && sign_action=true
        [[ "$force_verify_proof_action" == true ]] && verify_proof_action=true
        [[ "$force_sentry_sidecar" == true ]] && sentry_sidecar=true
        [[ "$force_pulumi" == true ]] && pulumi=true
        if [[ "$linux_rust" == true || "$windows_rust" == true || "$macos_rust" == true ]]; then
            rust=true
        fi
        if [[ ( "${EVENT_NAME:-}" == "pull_request" || "${EVENT_NAME:-}" == "push" ) && "$can_diff" == true ]]; then
            can_scope_secondary=true
        fi
    fi
fi

gha_rust="$rust"
gha_linux_rust="$linux_rust"
gha_windows_rust="$windows_rust"
gha_macos_rust="$macos_rust"
if [[ "$mode" == "check" && "$deps" == "true" ]]; then
    gha_rust=true
    gha_linux_rust=true
    gha_windows_rust=true
    gha_macos_rust=true
fi
if [[ "$mode" == "check" && "$binary_replay" == "true" ]]; then
    gha_rust=true
    gha_linux_rust=true
    gha_windows_rust=true
fi

if [[ "$mode" == "check" ]]; then
    if [[ "$gha_rust" != "true" ]]; then
        fault=false
        no_default=false
        e5=false
        doctest=false
    else
        fault=true
        no_default=true
        e5=true
        doctest=true
        if [[ "$can_scope_secondary" == true ]]; then
            script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
            graph_helper="${script_dir}/ci-scope-graph.py"
            py_bin=""
            if command -v python3 >/dev/null 2>&1; then
                py_bin="python3"
            elif command -v python >/dev/null 2>&1; then
                py_bin="python"
            fi
            if [[ -n "$py_bin" && -f "$graph_helper" && -f "$PWD/Cargo.toml" ]]; then
                if graph_out="$(printf '%s\n' "$changed" | "$py_bin" "$graph_helper" --repo-root "$PWD" 2>/dev/null)"; then
                    parsed_fault=""
                    parsed_no_default=""
                    parsed_e5=""
                    parsed_doctest=""
                    while IFS='=' read -r k v; do
                        v="${v%$'\r'}"
                        case "$k" in
                            fault) parsed_fault="$v" ;;
                            no_default) parsed_no_default="$v" ;;
                            e5) parsed_e5="$v" ;;
                            doctest) parsed_doctest="$v" ;;
                        esac
                    done <<< "$graph_out"
                    if [[ ( "$parsed_fault" == "true" || "$parsed_fault" == "false" ) &&
                          ( "$parsed_no_default" == "true" || "$parsed_no_default" == "false" ) &&
                          ( "$parsed_e5" == "true" || "$parsed_e5" == "false" ) &&
                          ( "$parsed_doctest" == "true" || "$parsed_doctest" == "false" ) ]]; then
                        fault="$parsed_fault"
                        no_default="$parsed_no_default"
                        e5="$parsed_e5"
                        doctest="$parsed_doctest"
                    fi
                fi
            fi
        fi
        [[ "$force_fault" == true ]] && fault=true
        [[ "$force_no_default" == true ]] && no_default=true
        [[ "$force_e5" == true ]] && e5=true
        [[ "$force_doctest" == true ]] && doctest=true
    fi

    linux_lanes=()
    [[ "$no_default" == "true" ]] && linux_lanes+=("NoDefaultBackend")
    [[ "$fault" == "true" ]] && linux_lanes+=("FaultInjection")
    linux_secondary_lanes="$(build_json_array "${linux_lanes[@]}")"

    macos_lanes=()
    [[ "$no_default" == "true" ]] && macos_lanes+=("NoDefaultBackend")
    [[ "$fault" == "true" ]] && macos_lanes+=("FaultInjection")
    macos_secondary_lanes="$(build_json_array "${macos_lanes[@]}")"

    windows_lanes=()
    [[ "$no_default" == "true" ]] && windows_lanes+=("NoDefaultTests")
    [[ "$fault" == "true" ]] && windows_lanes+=("FaultTests")
    windows_secondary_lanes="$(build_json_array "${windows_lanes[@]}")"

    echo "Changed scope (mode=$mode): rust=$gha_rust linux_rust=$gha_linux_rust windows_rust=$gha_windows_rust macos_rust=$gha_macos_rust macos_specific=$macos_specific static_scripts=$static_scripts conformance_static=$conformance_static docs_static=$docs_static prototype_browser=$prototype_browser actions=$actions automation=$automation m8_lab=$m8_lab cache_pruning=$cache_pruning sign_action=$sign_action verify_proof_action=$verify_proof_action sentry_sidecar=$sentry_sidecar pulumi=$pulumi tier=$tier affected_crates=$affected_crates fault=$fault no_default=$no_default e5=$e5 doctest=$doctest linux_secondary_lanes=$linux_secondary_lanes macos_secondary_lanes=$macos_secondary_lanes windows_secondary_lanes=$windows_secondary_lanes"
    echo "rust=$gha_rust" >> "$GITHUB_OUTPUT"
    echo "linux_rust=$gha_linux_rust" >> "$GITHUB_OUTPUT"
    echo "windows_rust=$gha_windows_rust" >> "$GITHUB_OUTPUT"
    echo "macos_rust=$gha_macos_rust" >> "$GITHUB_OUTPUT"
    echo "macos_specific=$macos_specific" >> "$GITHUB_OUTPUT"
    echo "static_scripts=$static_scripts" >> "$GITHUB_OUTPUT"
    echo "conformance_static=$conformance_static" >> "$GITHUB_OUTPUT"
    echo "docs_static=$docs_static" >> "$GITHUB_OUTPUT"
    echo "prototype_browser=$prototype_browser" >> "$GITHUB_OUTPUT"
    echo "actions=$actions" >> "$GITHUB_OUTPUT"
    echo "automation=$automation" >> "$GITHUB_OUTPUT"
    echo "m8_lab=$m8_lab" >> "$GITHUB_OUTPUT"
    echo "cache_pruning=$cache_pruning" >> "$GITHUB_OUTPUT"
    echo "sign_action=$sign_action" >> "$GITHUB_OUTPUT"
    echo "verify_proof_action=$verify_proof_action" >> "$GITHUB_OUTPUT"
    echo "sentry_sidecar=$sentry_sidecar" >> "$GITHUB_OUTPUT"
    echo "pulumi=$pulumi" >> "$GITHUB_OUTPUT"
    echo "tier=$tier" >> "$GITHUB_OUTPUT"
    echo "affected_crates=$affected_crates" >> "$GITHUB_OUTPUT"
    echo "fault=$fault" >> "$GITHUB_OUTPUT"
    echo "no_default=$no_default" >> "$GITHUB_OUTPUT"
    echo "e5=$e5" >> "$GITHUB_OUTPUT"
    echo "doctest=$doctest" >> "$GITHUB_OUTPUT"
    echo "linux_secondary_lanes=$linux_secondary_lanes" >> "$GITHUB_OUTPUT"
    echo "macos_secondary_lanes=$macos_secondary_lanes" >> "$GITHUB_OUTPUT"
    echo "windows_secondary_lanes=$windows_secondary_lanes" >> "$GITHUB_OUTPUT"
else
    echo "Changed scope (mode=$mode): rust=$gha_rust linux_rust=$gha_linux_rust windows_rust=$gha_windows_rust macos_rust=$gha_macos_rust macos_specific=$macos_specific static_scripts=$static_scripts conformance_static=$conformance_static docs_static=$docs_static prototype_browser=$prototype_browser actions=$actions automation=$automation m8_lab=$m8_lab cache_pruning=$cache_pruning sign_action=$sign_action verify_proof_action=$verify_proof_action sentry_sidecar=$sentry_sidecar pulumi=$pulumi tier=$tier affected_crates=$affected_crates"
    echo "rust=$gha_rust" >> "$GITHUB_OUTPUT"
    echo "linux_rust=$gha_linux_rust" >> "$GITHUB_OUTPUT"
    echo "windows_rust=$gha_windows_rust" >> "$GITHUB_OUTPUT"
    echo "macos_rust=$gha_macos_rust" >> "$GITHUB_OUTPUT"
    echo "macos_specific=$macos_specific" >> "$GITHUB_OUTPUT"
    echo "static_scripts=$static_scripts" >> "$GITHUB_OUTPUT"
    echo "conformance_static=$conformance_static" >> "$GITHUB_OUTPUT"
    echo "docs_static=$docs_static" >> "$GITHUB_OUTPUT"
    echo "prototype_browser=$prototype_browser" >> "$GITHUB_OUTPUT"
    echo "actions=$actions" >> "$GITHUB_OUTPUT"
    echo "automation=$automation" >> "$GITHUB_OUTPUT"
    echo "m8_lab=$m8_lab" >> "$GITHUB_OUTPUT"
    echo "cache_pruning=$cache_pruning" >> "$GITHUB_OUTPUT"
    echo "sign_action=$sign_action" >> "$GITHUB_OUTPUT"
    echo "verify_proof_action=$verify_proof_action" >> "$GITHUB_OUTPUT"
    echo "sentry_sidecar=$sentry_sidecar" >> "$GITHUB_OUTPUT"
    echo "pulumi=$pulumi" >> "$GITHUB_OUTPUT"
    echo "tier=$tier" >> "$GITHUB_OUTPUT"
    echo "affected_crates=$affected_crates" >> "$GITHUB_OUTPUT"
fi
