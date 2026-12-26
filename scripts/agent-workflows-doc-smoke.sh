#!/usr/bin/env bash
# Automated doc-smoke test for README.md's Quick terminal walkthrough and
# docs/guides/agent-workflows.md (scoped refusal, profile resolution, and
# linked workspace runs).
set -euo pipefail

ORD_BIN="${ORD:-target/debug/ord}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ord)
            if [[ $# -lt 2 ]]; then
                echo "error: --ord requires a path argument" >&2
                exit 2
            fi
            ORD_BIN="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--ord <path-to-ord-binary>]"
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$ORD_BIN" != /* ]]; then
    ORD_BIN="$(cd "$(dirname "$ORD_BIN")" && pwd)/$(basename "$ORD_BIN")"
fi

if [[ ! -x "$ORD_BIN" ]]; then
    echo "error: ord binary not found or not executable: $ORD_BIN" >&2
    exit 1
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ord-agent-workflows-smoke.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

export HOME="$TMP_ROOT/home"
export XDG_CONFIG_HOME="$TMP_ROOT/xdg-config"
export XDG_DATA_HOME="$TMP_ROOT/xdg-data"
export ORD="$ORD_BIN"
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$TMP_ROOT/repo"

cd "$TMP_ROOT/repo"
git init -q -b main
git config user.name "Ordinality Smoke"
git config user.email "smoke@example.com"

echo "==> 1. Initialize colocated repository"
"$ORD" init

echo "==> 2. Accepted path-scoped agent edit (src/** minus src/secrets/**)"
"$ORD" agent --name coder --scope "src/**" --deny-path "src/secrets/**" -m "add helper" -- \
    sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b }\n" > src/lib.rs && "$ORD" save -m "add helper"'

git_head_before="$(git rev-parse HEAD)"
ord_log_before="$("$ORD" log)"

echo "==> 3. Refused out-of-scope agent edit (src/secrets/key.txt)"
set +e
refusal_out="$("$ORD" agent --name coder --scope "src/**" --deny-path "src/secrets/**" -- \
    sh -c 'mkdir -p src/secrets && printf "top-secret\n" > src/secrets/key.txt && "$ORD" save -m "leak secret"' 2>&1)"
refusal_rc=$?
set -e

if [[ "$refusal_rc" -ne 1 ]]; then
    echo "error: expected out-of-scope agent run to exit 1, got $refusal_rc" >&2
    echo "$refusal_out" >&2
    exit 1
fi
if [[ "$refusal_out" != *"path(s) out of delegation scope: src/secrets/key.txt"* ]]; then
    echo "error: expected out-of-scope refusal message for src/secrets/key.txt" >&2
    echo "$refusal_out" >&2
    exit 1
fi

git_head_after="$(git rev-parse HEAD)"
ord_log_after="$("$ORD" log)"
if [[ "$git_head_before" != "$git_head_after" ]]; then
    echo "error: Git HEAD moved during refused out-of-scope agent run" >&2
    exit 1
fi
if [[ "$ord_log_before" != "$ord_log_after" ]]; then
    echo "error: Ordinality history changed during refused out-of-scope agent run" >&2
    exit 1
fi

"$ORD" restore src/secrets/key.txt

echo "==> 4. Proof bundle creation and offline verification"
printf 'release notes\n' > NOTES.md
"$ORD" proof create -m "add notes" --output notes.ocp
verify_out="$("$ORD" proof verify --repo . notes.ocp)"
if [[ "$verify_out" != *"proof accepted"* ]]; then
    echo "error: expected proof accepted, got: $verify_out" >&2
    exit 1
fi
rm -f notes.ocp

echo "==> 5. Inspect agent runs and roll back accepted run"
agent_list_out="$("$ORD" agent list)"
if [[ "$agent_list_out" != *"failed(1)"* || "$agent_list_out" != *"ended"* ]]; then
    echo "error: expected both failed(1) and ended runs in ord agent list" >&2
    echo "$agent_list_out" >&2
    exit 1
fi

accepted_run_id="$(printf '%s\n' "$agent_list_out" | awk '$2 == "ended" { print $1; exit }')"
if [[ -z "$accepted_run_id" ]]; then
    echo "error: could not locate accepted run ID in ord agent list" >&2
    exit 1
fi

show_out="$("$ORD" agent show "$accepted_run_id")"
if [[ "$show_out" != *"scope:      src/**"* || "$show_out" != *"deny:       src/secrets/**"* ]]; then
    echo "error: ord agent show missing expected scope/deny metadata" >&2
    echo "$show_out" >&2
    exit 1
fi

"$ORD" undo --run "$accepted_run_id" --yes
if [[ -e src/lib.rs ]]; then
    echo "error: expected src/lib.rs to be removed by ord undo --run" >&2
    exit 1
fi

echo "==> 6. Configure reusable guardrail profile and verify resolution"
"$ORD" config set agent.profile.backend.name backend-bot
"$ORD" config set agent.profile.backend.hours 2
"$ORD" config set agent.profile.backend.scope "src/**,tests/**"
"$ORD" config set agent.profile.backend.deny_paths "src/secrets/**,.env*"

policy_out="$("$ORD" agent policy --profile backend)"
for expected in \
    "profile:    backend" \
    "name:       backend-bot" \
    "hours:      2" \
    "scope:      src/**, tests/**" \
    "src/secrets/**" \
    ".env*"; do
    if [[ "$policy_out" != *"$expected"* ]]; then
        echo "error: ord agent policy --profile backend missing '$expected'" >&2
        echo "$policy_out" >&2
        exit 1
    fi
done

"$ORD" agent --profile backend -m "profile check" -- \
    sh -c 'mkdir -p src && printf "pub fn ok() {}\n" > src/profile_ok.rs && "$ORD" save -m "profile check"'

echo "==> 7. Linked workspace parallel agent workflow"
"$ORD" workspace add ../agent-docs --name docs
ws_list_before="$("$ORD" workspace list)"
if [[ "$ws_list_before" != *"default:"* || "$ws_list_before" != *"docs:"* ]]; then
    echo "error: expected default and docs in ord workspace list" >&2
    echo "$ws_list_before" >&2
    exit 1
fi

(
    cd ../agent-docs
    "$ORD" workspace update-stale
    "$ORD" agent --name docs-bot --scope "docs/**" -m "add docs" -- \
        sh -c 'mkdir -p docs && printf "# Notes\n" > docs/notes.md && "$ORD" save -m "add docs"'
)

"$ORD" workspace forget docs
ws_list_after="$("$ORD" workspace list)"
if [[ "$ws_list_after" == *"docs:"* ]]; then
    echo "error: expected docs workspace to be forgotten" >&2
    echo "$ws_list_after" >&2
    exit 1
fi

echo "Agent workflows doc smoke test passed."
