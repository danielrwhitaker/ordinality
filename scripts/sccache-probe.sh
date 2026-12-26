#!/usr/bin/env bash
# GitHub Actions step: use sccache for later steps only when a server answers.
#
# `sccache --show-stats` exits 0 with empty counters when no server is running, so
# liveness is read from its JSON output: `effective_cache_mode` is null unless the
# stats came from a server. Clear inherited wrappers on failure so a missing
# or failed sccache server cannot block the checks.
set -euo pipefail

disable_sccache() {
    local reason="${1:-no live server}"
    echo "sccache: ${reason}; building without a wrapper"
    echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"
    echo "CARGO_BUILD_RUSTC_WRAPPER=" >> "$GITHUB_ENV"
    local cc_cmd="${CC:-}"
    cc_cmd="${cc_cmd#"${cc_cmd%%[![:space:]]*}"}"
    cc_cmd="${cc_cmd%%[[:space:]]*}"
    case "$cc_cmd" in
        sccache | */sccache)
            echo "CC=" >> "$GITHUB_ENV"
            ;;
    esac
    local aws_lc_cc_cmd="${AWS_LC_SYS_CC:-}"
    aws_lc_cc_cmd="${aws_lc_cc_cmd#"${aws_lc_cc_cmd%%[![:space:]]*}"}"
    aws_lc_cc_cmd="${aws_lc_cc_cmd%%[[:space:]]*}"
    case "$aws_lc_cc_cmd" in
        sccache | */sccache)
            echo "AWS_LC_SYS_CC=" >> "$GITHUB_ENV"
            ;;
    esac
    if [[ "${SCCACHE_GHA_ENABLED:-}" == "true" ]]; then
        echo "SCCACHE_GHA_ENABLED=" >> "$GITHUB_ENV"
        echo "SCCACHE_GHA_RW_MODE=" >> "$GITHUB_ENV"
    elif [[ -n "${SCCACHE_GHA_RW_MODE:-}" ]]; then
        echo "SCCACHE_GHA_RW_MODE=" >> "$GITHUB_ENV"
    fi
    echo "enabled=false" >> "$GITHUB_OUTPUT"
    exit 0
}

# Unset empty GHA cache variables so sccache sees them as absent rather than empty strings.
[[ -z "${SCCACHE_GHA_ENABLED:-}" ]] && unset SCCACHE_GHA_ENABLED
[[ -z "${SCCACHE_GHA_RW_MODE:-}" ]] && unset SCCACHE_GHA_RW_MODE

if [[ "${SCCACHE_GHA_ENABLED:-}" == "true" ]]; then
    if [[ -z "${ACTIONS_RUNTIME_TOKEN:-}" ]] || { [[ -z "${ACTIONS_RESULTS_URL:-}" ]] && [[ -z "${ACTIONS_CACHE_URL:-}" ]]; }; then
        disable_sccache "GitHub Actions cache runtime environment unavailable"
    fi
    export SCCACHE_GHA_RW_MODE="${SCCACHE_GHA_RW_MODE:-READ_ONLY}"
fi

# Locate sccache in common tool install directories if not already on PATH.
if ! command -v sccache >/dev/null 2>&1; then
    for candidate_dir in "${HOME:-}/.cargo/bin" "${HOME:-}/.install-action/bin"; do
        if [[ -n "$candidate_dir" && -x "$candidate_dir/sccache" ]]; then
            export PATH="$candidate_dir:$PATH"
            if [[ -n "${GITHUB_PATH:-}" ]]; then
                echo "$candidate_dir" >> "$GITHUB_PATH"
            fi
            break
        fi
    done
fi

sccache_live() {
    local stats
    stats="$(sccache --show-stats --stats-format=json 2>/dev/null)" || return 1
    [[ -n "$stats" ]] || return 1
    if command -v jq >/dev/null 2>&1; then
        printf '%s\n' "$stats" | jq -e 'type == "object" and (.effective_cache_mode | type == "string" and length > 0)' >/dev/null 2>&1
    elif command -v python3 >/dev/null 2>&1; then
        printf '%s\n' "$stats" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
mode = data.get("effective_cache_mode") if isinstance(data, dict) else None
sys.exit(0 if isinstance(mode, str) and len(mode) > 0 else 1)
' >/dev/null 2>&1
    else
        return 1
    fi
}

if command -v sccache >/dev/null 2>&1 &&
    { sccache_live || { sccache --start-server >/dev/null 2>&1 && sccache_live; }; }; then
    echo "RUSTC_WRAPPER=sccache" >> "$GITHUB_ENV"
    if [[ "${SCCACHE_GHA_ENABLED:-}" == "true" ]]; then
        echo "SCCACHE_GHA_ENABLED=true" >> "$GITHUB_ENV"
        echo "SCCACHE_GHA_RW_MODE=${SCCACHE_GHA_RW_MODE}" >> "$GITHUB_ENV"
    elif [[ -z "${CC:-}" ]] && command -v cc >/dev/null 2>&1; then
        echo "CC=sccache cc" >> "$GITHUB_ENV"
    fi
    if [[ -z "${AWS_LC_SYS_CC+x}" ]]; then
        if [[ -n "${CC:-}" ]]; then
            cc_cmd="${CC}"
            cc_cmd="${cc_cmd#"${cc_cmd%%[![:space:]]*}"}"
            cc_cmd="${cc_cmd%%[[:space:]]*}"
            case "$cc_cmd" in
                sccache | */sccache)
                    echo "AWS_LC_SYS_CC=${CC}" >> "$GITHUB_ENV"
                    ;;
                *)
                    echo "AWS_LC_SYS_CC=sccache ${CC}" >> "$GITHUB_ENV"
                    ;;
            esac
        elif command -v cc >/dev/null 2>&1; then
            echo "AWS_LC_SYS_CC=sccache cc" >> "$GITHUB_ENV"
        fi
    fi
    echo "enabled=true" >> "$GITHUB_OUTPUT"
else
    disable_sccache "no live server"
fi
