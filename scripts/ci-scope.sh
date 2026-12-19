#!/usr/bin/env bash
# Path-scoping classifier shared by GitHub Actions and local Git hooks.
# Decides whether changed files can affect Rust checks (rust), dependency /
# build-firewall / policy checks (deps), GitHub Actions workflows/actions
# (actions), action SHA pin validation (action_pins), or automation / hook
# scripts (automation). Fails open when the diff cannot be read or classified
# so a checkout or history problem never becomes a silent skipped check.
#
# Modes:
#   scripts/ci-scope.sh [--mode check|codeql]
#                                       GitHub Actions mode (writes rust=<bool> and
#                                       actions=<bool> to GITHUB_OUTPUT)
#   scripts/ci-scope.sh [--mode check|codeql] --classify-stdin
#                                       Reads newline-delimited paths from stdin and prints
#                                       rust=<bool>, deps=<bool>, actions=<bool>,
#                                       action_pins=<bool>, and automation=<bool> to stdout.
set -euo pipefail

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

is_zero_oid() {
    case "${1:-}" in
        ""|*[!0]*) return 1 ;;
        *) return 0 ;;
    esac
}

classify_paths() {
    local changed="$1"
    rust=true
    deps=true
    actions=true
    action_pins=true
    automation=true

    if [[ -z "$changed" ]]; then
        return 0
    fi

    local saw_path=false
    rust=false
    deps=false
    actions=false
    action_pins=false
    automation=false
    while IFS= read -r path; do
        path="${path%$'\r'}"
        [[ -z "${path//[[:space:]]/}" ]] && continue
        saw_path=true
        case "$path" in
            .github/workflows/*|.github/actions/*|actions/*)
                actions=true
                ;;
        esac
        case "$path" in
            .github/workflows/*|actions/*/action.yml|actions/*/action.yaml|scripts/check-action-pins.py)
                action_pins=true
                ;;
        esac
        case "$path" in
            scripts/automation/*|.githooks/*|scripts/ci-scope.sh|scripts/prune-gha-target-caches.py|scripts/prune-target-cache.py|scripts/restore-git-mtime.py)
                automation=true
                ;;
        esac
        if [[ "$mode" == "codeql" ]]; then
            case "$path" in
                .github/workflows/codeql.yml)
                    rust=true
                    actions=true
                    ;;
                .github/codeql/*)
                    rust=true
                    ;;
                scripts/*.rs|scripts/Cargo.toml|scripts/*/Cargo.toml|scripts/Cargo.lock|scripts/*/Cargo.lock)
                    rust=true
                    ;;
                .github/workflows/*|.github/actions/*|actions/*|docs/*|*.md|.kiro/*|.agents/*|.claude/*|.codex/*|.cursor/*|.factory/*|.opencode/*|.pi/*|.entire/*|scripts/*|LICENSE*|NOTICE|.gitignore|.mergify.yml) ;;
                *) rust=true ;;
            esac
        else
            case "$path" in
                .github/workflows/check.yml) rust=true ;;
                .github/workflows/*|docs/*|*.md|.kiro/*|.agents/*|.claude/*|.codex/*|.cursor/*|.factory/*|.opencode/*|.pi/*|.entire/*|scripts/automation/*|scripts/ci-runner/*|LICENSE*|NOTICE|.gitignore|.mergify.yml) ;;
                *) rust=true ;;
            esac
        fi
        case "$path" in
            Cargo.toml|*/Cargo.toml|Cargo.lock|*/Cargo.lock|deny.toml|supply-chain/*|crates/pqvcs-build-firewall/*|rust-toolchain.toml|.cargo/*|.github/workflows/check.yml)
                deps=true
                ;;
        esac
    done <<< "$changed"

    if [[ "$saw_path" != true ]]; then
        rust=true
        deps=true
        actions=true
        action_pins=true
        automation=true
    fi
}

if [[ "$classify_stdin" == true ]]; then
    if input="$(cat)"; then
        classify_paths "$input"
    else
        rust=true
        deps=true
        actions=true
        action_pins=true
        automation=true
    fi
    printf 'rust=%s\ndeps=%s\nactions=%s\naction_pins=%s\nautomation=%s\n' "$rust" "$deps" "$actions" "$action_pins" "$automation"
    exit 0
fi

rust=true
deps=true
actions=true
if [[ "${EVENT_NAME:-}" == "pull_request" || "${EVENT_NAME:-}" == "push" ]]; then
    changed=""
    can_diff=true

    if [[ -z "${BASE_SHA:-}" || -z "${HEAD_SHA:-}" ]] || is_zero_oid "${BASE_SHA:-}" || is_zero_oid "${HEAD_SHA:-}"; then
        can_diff=false
    fi
    if [[ "${EVENT_NAME:-}" == "push" && "${EVENT_FORCED:-}" == "true" ]]; then
        can_diff=false
    fi

    if [[ "$can_diff" == true ]]; then
        if [[ "${EVENT_NAME:-}" == "pull_request" ]]; then
            changed="$(git diff --name-only --no-renames "$BASE_SHA...$HEAD_SHA" 2>/dev/null || true)"
        else
            changed="$(git diff --name-only --no-renames "$BASE_SHA..$HEAD_SHA" 2>/dev/null || true)"
        fi

        # A shallow checkout normally cannot resolve the diff locally.
        # Ask GitHub for the comparison between the event's exact base and head commits;
        # unlike the pull-request files endpoint, this cannot drift to a newer head on rerun.
        if [[ -z "$changed" ]]; then
            repo="${GH_REPO:-${GITHUB_REPOSITORY:-}}"
            if [[ -n "$repo" ]] && command -v gh >/dev/null 2>&1; then
                if api_rows="$(gh api "repos/${repo}/compare/${BASE_SHA}...${HEAD_SHA}" --jq '.files[] | [(.filename // ""), (.previous_filename // "")] | @tsv' 2>/dev/null)" && [[ -n "$api_rows" ]]; then
                    file_count="$(printf '%s\n' "$api_rows" | grep -c . || true)"
                    # The compare endpoint truncates its file list at 300 entries. Treat the
                    # ceiling as unknown rather than risk classifying a partial list.
                    if [[ "$file_count" -gt 0 && "$file_count" -lt 300 ]]; then
                        changed="$(printf '%s\n' "$api_rows" | tr '\t' '\n')"
                    fi
                fi
            fi
        fi
    fi

    if [[ -z "$changed" ]]; then
        rust=true
        actions=true
    else
        classify_paths "$changed"
    fi
fi

echo "Changed scope (mode=$mode): rust=$rust actions=$actions"
echo "rust=$rust" >> "$GITHUB_OUTPUT"
echo "actions=$actions" >> "$GITHUB_OUTPUT"
