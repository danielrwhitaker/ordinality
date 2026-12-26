#!/usr/bin/env bash
# Self-test for the Experiment 2 harness's scenario supervision: a scenario
# that never started must not count as a result, and a rejected `timeout`
# must stop the harness before any row. Needs only bash and coreutils.
# Usage (from anywhere):  scripts/experiment-2/selftest.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
E2E_ROOT="$PWD"
export E2E_ROOT
# shellcheck source=scripts/experiment-2/lib.sh
source scripts/experiment-2/lib.sh

tmp="$(mktemp -d)"
slow_pid=""
cleanup() {
    if [ -n "$slow_pid" ]; then
        kill "$slow_pid" 2>/dev/null || true
        wait "$slow_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
failures=0
check() {
    local name="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s\n' "$name"
        failures=$((failures + 1))
    fi
}

# A `timeout` like BusyBox's that rejects --kill-after.
mkdir -p "$tmp/rejecting" "$tmp/repo"
if command -v timeout >/dev/null 2>&1; then
    # Start the 1-second timeout check early so it overlaps with the other
    # checks, using dedicated output/error files to avoid racing on $tmp/out.
    E2E_SCENARIO_TIMEOUT=1 e2e_run_eval "$tmp/repo" 'sleep 10' "$tmp/slow.out" "$tmp/slow.err" "" "$tmp" "" >"$tmp/slow.code" &
    slow_pid=$!
fi
cat > "$tmp/rejecting/timeout" <<'SH'
#!/bin/sh
echo "timeout: unrecognized option '$1'" >&2
exit 125
SH
chmod +x "$tmp/rejecting/timeout"
rejecting_path="$tmp/rejecting:$PATH"

supervisor_rejects() {
    ! PATH="$rejecting_path" e2e_validate_supervisor 2>/dev/null
}
check 'a timeout that rejects its options stops the harness' supervisor_rejects

duration_rejected() {
    ! E2E_SCENARIO_TIMEOUT="$1" e2e_validate_supervisor 2>/dev/null
}
check 'a non-numeric duration stops the harness' duration_rejected 2m
check 'a zero duration stops the harness' duration_rejected 00

run_eval() {
    e2e_run_eval "$tmp/repo" "$1" "$tmp/out" "$tmp/err" "" "$tmp" ""
}

never_started() {
    local code
    code="$(PATH="$rejecting_path" run_eval 'git --version')"
    e2e_launch_failed "$code"
}
check 'a rejected launch is reported as launch-failed' never_started

matching_launch_failures_fail() {
    E2E_ROW_PROBLEMS=()
    e2e_check_scenario_codes launch-failed:125 launch-failed:125 "$tmp/err" "$tmp/err"
    [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ]
}
check 'matching launch failures are a row problem' matching_launch_failures_fail

one_sided_launch_failure_fails() {
    E2E_ROW_PROBLEMS=()
    e2e_check_scenario_codes 0 launch-failed:126 "$tmp/err" "$tmp/err"
    [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ]
}
check 'a one-sided launch failure is a row problem' one_sided_launch_failure_fails

matching_statuses_pass() {
    E2E_ROW_PROBLEMS=()
    e2e_check_scenario_codes 1 1 "$tmp/err" "$tmp/err"
    [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ]
}
check 'matching scenario statuses are not a problem' matching_statuses_pass

timeouts_fail() {
    E2E_ROW_PROBLEMS=()
    e2e_check_scenario_codes 124 124 "$tmp/err" "$tmp/err"
    [ "${#E2E_ROW_PROBLEMS[@]}" -ge 1 ]
}
check 'matching timeouts are a row problem' timeouts_fail

if command -v timeout >/dev/null 2>&1; then
    check 'the system timeout passes validation' e2e_validate_supervisor
    scenario_status() {
        [ "$(run_eval "$1")" = "$2" ] && [ ! -e "$tmp/out.started" ]
    }
    check 'a scenario exit status passes through' scenario_status 'exit 3' 3
    check 'a successful scenario reports 0' scenario_status 'true' 0
    unset_variable_fails() {
        local code
        code="$(run_eval 'echo "$experiment_selftest_unset"')"
        ! e2e_launch_failed "$code" && [ "$code" != 0 ]
    }
    check 'scenarios run with set -u' unset_variable_fails
fi

missing_fault_binary_fails() {
    local code=0
    E2E_ORD_FAULT_BIN='' ord_fault index-done "$tmp/fault" save 2>/dev/null || code=$?
    [ "$code" = 90 ]
}
check 'fault rows fail without a fault-injection ord binary' missing_fault_binary_fails

jobs_rejected() {
    ! e2e_validate_jobs "$1" 2>/dev/null
}
check 'non-numeric --jobs is rejected' jobs_rejected abc
check 'zero --jobs is rejected' jobs_rejected 0
check 'double-zero --jobs is rejected' jobs_rejected 00
check 'negative --jobs is rejected' jobs_rejected -2

jobs_accepted() {
    local want="$2"
    (
        e2e_validate_jobs "$1"
        [ "$E2E_JOBS" = "$want" ]
    )
}
check 'positive integer --jobs is accepted' jobs_accepted 4 4
check 'leading-zero --jobs normalizes to decimal' jobs_accepted 08 8

cli_jobs_validation() {
    local rc=0
    bash scripts/experiment-2.sh --jobs 0 --list-only >/dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ] || return 1
    rc=0
    bash scripts/experiment-2.sh --jobs abc --list-only >/dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ] || return 1
    rc=0
    bash scripts/experiment-2.sh --jobs >/dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ] || return 1
    bash scripts/experiment-2.sh --jobs 2 --list-only >/dev/null 2>&1
}
check 'experiment-2.sh validates --jobs before running rows' cli_jobs_validation

normalize_parity() {
    local dir="$tmp/norm"
    mkdir -p "$dir/bin"
    local repo="$dir/work/row.1/colocated"
    local remote="$dir/work/row.1/remote-colocated.git"
    local work="$dir/work"

    # Empty file fast path
    : > "$dir/empty.in"
    e2e_normalize_file "$dir/empty.in" "$dir/empty.out" "$repo" "$remote" "$work"
    [ -f "$dir/empty.out" ] && [ ! -s "$dir/empty.out" ] || return 1

    # Non-empty file with POSIX paths, stripped .git remote, and simulated Windows paths
    cat > "$dir/fake-cygpath.in" <<EOF
repo=$repo
remote=$remote
remote_nogit=${remote%.git}
work=$work/other
win_repo=C:\tmp\work\row.1\colocated
win_repo_fwd=C:/tmp/work/row.1/colocated
win_remote=C:\tmp\work\row.1\remote-colocated.git
win_remote_fwd=C:/tmp/work/row.1/remote-colocated.git
win_work=C:\tmp\work\extra
win_work_fwd=C:/tmp/work/extra
EOF
    cat > "$dir/expected.out" <<'EOF'
repo=<repo>
remote=<remote>
remote_nogit=<remote>
work=<work>/other
win_repo=<repo>
win_repo_fwd=<repo>
win_remote=<remote>
win_remote_fwd=<remote>
win_work=<work>\extra
win_work_fwd=<work>/extra
EOF
    cat > "$dir/bin/cygpath" <<EOF
#!/bin/sh
case "\$2" in
    "$repo") printf '%s\n' 'C:\tmp\work\row.1\colocated' ;;
    "$remote") printf '%s\n' 'C:\tmp\work\row.1\remote-colocated.git' ;;
    "$work") printf '%s\n' 'C:\tmp\work' ;;
    *) printf '%s\n' "\$2" ;;
esac
EOF
    chmod +x "$dir/bin/cygpath"
    PATH="$dir/bin:$PATH" e2e_normalize_file "$dir/fake-cygpath.in" "$dir/actual.out" "$repo" "$remote" "$work"
    cmp -s "$dir/expected.out" "$dir/actual.out" || return 1

    # No-match in-place normalization preserves content without rewriting
    printf 'plain output without any repo path\n' > "$dir/nomatch.txt"
    cp "$dir/nomatch.txt" "$dir/nomatch.expected"
    e2e_normalize_file "$dir/nomatch.txt" "$dir/nomatch.txt" "$repo" "$remote" "$work"
    cmp -s "$dir/nomatch.expected" "$dir/nomatch.txt" || return 1

    # Matching in-place normalization and no-trailing-newline preservation
    printf 'inline %s tail' "$repo" > "$dir/inplace.txt"
    printf 'inline <repo> tail' > "$dir/inplace.expected"
    e2e_normalize_file "$dir/inplace.txt" "$dir/inplace.txt" "$repo" "$remote" "$work"
    cmp -s "$dir/inplace.expected" "$dir/inplace.txt" || return 1

    # Binary / NUL byte file falls back to sed and preserves NUL bytes
    printf 'before\0%s\0after\n' "$repo" > "$dir/binary.in"
    printf 'before\0<repo>\0after\n' > "$dir/binary.expected"
    e2e_normalize_file "$dir/binary.in" "$dir/binary.out" "$repo" "$remote" "$work"
    cmp -s "$dir/binary.expected" "$dir/binary.out" || return 1

    # Large file (> 64 KiB) falls back to sed and normalizes trailing paths
    awk 'BEGIN { for (i = 0; i < 4200; i++) printf "0123456789abcdef\n" }' > "$dir/large.in"
    printf 'tail=%s\n' "$repo" >> "$dir/large.in"
    awk 'BEGIN { for (i = 0; i < 4200; i++) printf "0123456789abcdef\n" }' > "$dir/large.expected"
    printf 'tail=<repo>\n' >> "$dir/large.expected"
    e2e_normalize_file "$dir/large.in" "$dir/large.out" "$repo" "$remote" "$work"
    cmp -s "$dir/large.expected" "$dir/large.out"
}
check 'e2e_normalize_file matches baseline on empty, POSIX, Windows, in-place, NUL, and large files' normalize_parity

file_manifest_parity() {
    local dir="$tmp/manifest-repo"
    mkdir -p "$dir/sub/deep" "$dir/.git" "$dir/.ord"
    printf 'hello\n' > "$dir/README.md"
    printf '#!/bin/sh\necho hi\n' > "$dir/sub/run.sh"
    chmod +x "$dir/sub/run.sh" 2>/dev/null || true
    printf 'nested file\n' > "$dir/sub/deep/a b.txt"
    printf 'ignored git\n' > "$dir/.git/HEAD"
    printf 'ignored ord\n' > "$dir/.ord/state"
    ln -s README.md "$dir/link-to-readme" 2>/dev/null || true

    # Reference per-file baseline
    (
        cd "$dir" || exit 1
        find . \( -name .git -o -name .ord \) -prune -o -print0 2>/dev/null \
            | LC_ALL=C sort -z \
            | while IFS= read -r -d '' path; do
                local_rel="${path#./}"
                [ "$local_rel" = "." ] && continue
                if [ -L "$path" ]; then
                    target="$(readlink "$path")" || exit 1
                    printf 'L %s -> %s\n' "$local_rel" "$target"
                elif [ -f "$path" ]; then
                    mode="$(stat -c '%a' -- "$path" 2>/dev/null || printf '?')" || exit 1
                    hash="$(sha256sum -- "$path" 2>/dev/null | awk 'NR == 1 { print $1 }')" || exit 1
                    printf 'F %s %s %s\n' "$mode" "$hash" "$local_rel"
                elif [ -d "$path" ]; then
                    printf 'D %s\n' "$local_rel"
                else
                    printf 'O %s\n' "$local_rel"
                fi
            done
    ) > "$tmp/manifest.expected"
    e2e_file_manifest "$dir" > "$tmp/manifest.actual"
    cmp -s "$tmp/manifest.expected" "$tmp/manifest.actual" || return 1
    E2E_FIND_HAS_PRINTF=0 e2e_file_manifest "$dir" > "$tmp/manifest.bsd"
    cmp -s "$tmp/manifest.expected" "$tmp/manifest.bsd"
}
check 'e2e_file_manifest matches per-file baseline byte for byte' file_manifest_parity

capture_state_parity() {
    local dir="$tmp/state-repo"
    mkdir -p "$dir"

    # Reference baseline matching the original separate git commands and per-file manifest.
    baseline_capture_state() {
        local repo="$1" out="$2"
        (
            cd "$repo" || exit 1
            {
                printf '[head]\n'
                git symbolic-ref -q HEAD || printf '<detached-or-unborn>\n'
                git rev-parse --verify HEAD 2>/dev/null || printf '<no-head>\n'
                printf '[refs]\n'
                git for-each-ref --format='%(refname) %(objectname) %(objecttype)' 2>/dev/null | grep -v '^refs/ord/' || true
                printf '[index]\n'
                git ls-files --stage || exit 1
                printf '[index-tags]\n'
                git ls-files -t || exit 1
                printf '[files]\n'
                find . \( -name .git -o -name .ord \) -prune -o -print0 2>/dev/null \
                    | LC_ALL=C sort -z \
                    | while IFS= read -r -d '' path; do
                        local_rel="${path#./}"
                        [ "$local_rel" = "." ] && continue
                        if [ -L "$path" ]; then
                            target="$(readlink "$path")" || exit 1
                            printf 'L %s -> %s\n' "$local_rel" "$target"
                        elif [ -f "$path" ]; then
                            mode="$(stat -c '%a' -- "$path" 2>/dev/null || printf '?')" || exit 1
                            hash="$(sha256sum -- "$path" 2>/dev/null | awk 'NR == 1 { print $1 }')" || exit 1
                            printf 'F %s %s %s\n' "$mode" "$hash" "$local_rel"
                        elif [ -d "$path" ]; then
                            printf 'D %s\n' "$local_rel"
                        else
                            printf 'O %s\n' "$local_rel"
                        fi
                    done
            }
        ) >"$out" 2>"$out.err"
    }

    assert_state_matches() {
        local label="$1"
        baseline_capture_state "$dir" "$tmp/state-$label.expected" || return 1
        e2e_capture_state "$dir" "$tmp/state-$label.actual" || return 1
        cmp -s "$tmp/state-$label.expected" "$tmp/state-$label.actual" || return 1
        # Verify BSD find fallback and git for-each-ref grep fallback byte-for-byte.
        E2E_FIND_HAS_PRINTF=0 E2E_GIT_FOR_EACH_REF_EXCLUDE=0 \
            e2e_capture_state "$dir" "$tmp/state-$label.fallback" || return 1
        cmp -s "$tmp/state-$label.expected" "$tmp/state-$label.fallback" || return 1
    }

    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$tmp/state-gitconfig"
        : > "$GIT_CONFIG_GLOBAL"
        cd "$dir" || exit 1
        git init -q --template= -b main .
        git config user.name 'Selftest'
        git config user.email 'selftest@example.invalid'

        # 1. Unborn HEAD (empty index and working tree, then with staged file)
        assert_state_matches unborn-empty || exit 1

        mkdir -p sub .ord
        printf 'hello\n' > README.md
        printf '#!/bin/sh\necho hi\n' > sub/run.sh
        chmod +x sub/run.sh 2>/dev/null || true
        printf 'spaced content\n' > 'sub/a b.txt'
        printf 'ignored ord\n' > .ord/state
        ln -s README.md link-to-readme 2>/dev/null || true
        git add README.md sub/run.sh 'sub/a b.txt'
        [ ! -L link-to-readme ] || git add link-to-readme
        assert_state_matches unborn-staged || exit 1

        # 2. Attached HEAD with refs/ord/* exclusion and staged index modifications
        git commit -q -m 'initial'
        git update-ref refs/ord/internal HEAD
        git update-ref refs/heads/feature HEAD
        printf 'staged update\n' >> README.md
        git add README.md
        printf 'untracked\n' > untracked.txt
        assert_state_matches attached || exit 1
        ! grep -q '^refs/ord/' "$tmp/state-attached.actual" || exit 1

        # 3. Detached HEAD
        git checkout -q --detach HEAD
        assert_state_matches detached || exit 1
        grep -q '^<detached-or-unborn>$' "$tmp/state-detached.actual" || exit 1

        # 4. HEAD pointing under refs/ord/* falls back to git rev-parse
        git symbolic-ref HEAD refs/ord/internal
        assert_state_matches ord-head || exit 1
        grep -q '^refs/ord/internal$' "$tmp/state-ord-head.actual" || exit 1
    )
}
check 'e2e_capture_state matches baseline across HEAD states, refs/ord exclusion, and fallbacks' capture_state_parity

capture_config_hooks_parity() {
    ref_capture_config_hooks() {
        local repo="$1" out="$2"
        (
            cd "$repo" || exit 1
            {
                printf '[config]\n'
                if [ -f .git/config ]; then
                    cat .git/config || exit 1
                else
                    printf '<missing>\n'
                fi
                printf '[hooks]\n'
                if [ -d .git/hooks ]; then
                    find .git/hooks -type f -print0 2>/dev/null | LC_ALL=C sort -z | while IFS= read -r -d '' hook; do
                        mode="$(stat -c '%a' -- "$hook" 2>/dev/null || printf '?')" || exit 1
                        hash="$(sha256sum -- "$hook" 2>/dev/null | awk 'NR == 1 { print $1 }')" || exit 1
                        printf '%s %s %s\n' "$mode" "$hash" "$hook"
                    done
                else
                    printf '<no hooks directory>\n'
                fi
            }
        ) >"$out" 2>"$out.err"
    }

    # 1. Repo with default .sample hooks, custom executable hook, and space in filename
    local repo_full="$tmp/hooks-full"
    command git init -q "$repo_full"
    printf '#!/bin/sh\nexit 0\n' > "$repo_full/.git/hooks/pre-commit"
    chmod +x "$repo_full/.git/hooks/pre-commit" 2>/dev/null || true
    printf '#!/bin/sh\necho spaced\n' > "$repo_full/.git/hooks/custom hook.sh"
    ref_capture_config_hooks "$repo_full" "$tmp/hooks-full.expected"
    e2e_capture_config_hooks "$repo_full" "$tmp/hooks-full.actual"
    cmp -s "$tmp/hooks-full.expected" "$tmp/hooks-full.actual" || return 1

    # 2. Empty .git/hooks directory (must succeed under set -u)
    local repo_empty="$tmp/hooks-empty"
    mkdir -p "$repo_empty/.git/hooks"
    printf '[core]\n\trepositoryformatversion = 0\n' > "$repo_empty/.git/config"
    ref_capture_config_hooks "$repo_empty" "$tmp/hooks-empty.expected"
    e2e_capture_config_hooks "$repo_empty" "$tmp/hooks-empty.actual"
    cmp -s "$tmp/hooks-empty.expected" "$tmp/hooks-empty.actual" || return 1

    # 3. Missing .git/hooks directory and missing .git/config
    local repo_missing="$tmp/hooks-missing"
    mkdir -p "$repo_missing/.git"
    ref_capture_config_hooks "$repo_missing" "$tmp/hooks-missing.expected"
    e2e_capture_config_hooks "$repo_missing" "$tmp/hooks-missing.actual"
    cmp -s "$tmp/hooks-missing.expected" "$tmp/hooks-missing.actual" || return 1

    # 4. Hidden hook file in an otherwise empty .git/hooks directory, and
    #    nullglob/dotglob restoration in both unset and set states.
    local repo_hidden="$tmp/hooks-hidden"
    mkdir -p "$repo_hidden/.git/hooks"
    printf '[core]\n\trepositoryformatversion = 0\n' > "$repo_hidden/.git/config"
    printf '#!/bin/sh\nexit 0\n' > "$repo_hidden/.git/hooks/.hidden-hook"
    ref_capture_config_hooks "$repo_hidden" "$tmp/hooks-hidden.expected"
    (
        shopt -u nullglob dotglob
        e2e_capture_config_hooks "$repo_hidden" "$tmp/hooks-hidden.actual" || exit 1
        ! shopt -q nullglob || exit 1
        ! shopt -q dotglob || exit 1
        shopt -s nullglob dotglob
        e2e_capture_config_hooks "$repo_empty" "$tmp/hooks-empty-set.actual" || exit 1
        shopt -q nullglob || exit 1
        shopt -q dotglob || exit 1
    ) || return 1
    cmp -s "$tmp/hooks-hidden.expected" "$tmp/hooks-hidden.actual" || return 1
    cmp -s "$tmp/hooks-empty.expected" "$tmp/hooks-empty-set.actual" || return 1
    grep -Fq '.git/hooks/.hidden-hook' "$tmp/hooks-hidden.actual"
}
check 'e2e_capture_config_hooks matches per-file baseline byte for byte' capture_config_hooks_parity

commit_retention_parity() {
    local dir="$tmp/commit-retention"
    local row="$dir/row"
    mkdir -p "$dir/repo" "$dir/bin" "$row"
    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"

        git init -q --template= -b main "$dir/repo"
        git -C "$dir/repo" config user.name 'Selftest'
        git -C "$dir/repo" config user.email 'selftest@example.invalid'
        printf 'base\n' > "$dir/repo/a.txt"
        git -C "$dir/repo" add a.txt
        git -C "$dir/repo" commit -q -m 'base'
        local c_reach
        c_reach="$(git -C "$dir/repo" rev-parse HEAD)"

        local c_mapped="111111111111aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        local c_log1="222222222222bbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        local c_log2="333333333333cccccccccccccccccccccccccccc"
        local c_miss1="444444444444dddddddddddddddddddddddddddd"
        local c_miss2="555555555555eeeeeeeeeeeeeeeeeeeeeeeeeeee"

        cat > "$dir/bin/fake-ord" <<EOF
#!/bin/sh
if [ "\${1:-}" = "git" ] && [ "\${2:-}" = "mapping" ]; then
    printf '%s ord-change-1\n' "$c_mapped"
    exit 0
fi
if [ "\${1:-}" = "log" ]; then
    printf 'entry (git:%s) and sibling (git:%s) on same line\n' "${c_log1:0:12}" "${c_log2:0:12}"
    exit 0
fi
exit 1
EOF
        chmod +x "$dir/bin/fake-ord"
        export E2E_ORD_BIN="$dir/bin/fake-ord"

        # Case 1: mix of reachable, mapped, multi-prefix ord log line, and two missing commits
        printf '%s\n%s\n%s\n%s\n%s\n%s\n' \
            "$c_reach" "$c_mapped" "$c_log1" "$c_log2" "$c_miss1" "$c_miss2" \
            > "$row/union"
        E2E_ROW_PROBLEMS=()
        E2E_ROW_NOTES=()
        e2e_check_commit_retention "$dir/repo" "$row/union" "$row"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ] || exit 1
        printf '%s\n%s\n' "$c_miss1" "$c_miss2" > "$row/missing.expected"
        cmp -s "$row/missing.expected" "$row/missing-commits" || exit 1
        printf '%s\n' "${E2E_ROW_PROBLEMS[0]}" | grep -Fq "2 commit(s)" || exit 1
        printf '%s\n' "${E2E_ROW_PROBLEMS[0]}" | grep -Fq "first: $c_miss1" || exit 1

        # Case 2: all commits retained (0 missing)
        printf '%s\n%s\n%s\n%s\n' "$c_reach" "$c_mapped" "$c_log1" "$c_log2" > "$row/union-ok"
        E2E_ROW_PROBLEMS=()
        e2e_check_commit_retention "$dir/repo" "$row/union-ok" "$row"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ] || exit 1
        [ ! -s "$row/missing-commits" ]
    )
}
check 'e2e_check_commit_retention matches reachable, mapping, and multi-prefix ord log lines' commit_retention_parity

file_state_ledger_parity() {
    local dir="$tmp/ledger-repo"
    mkdir -p "$dir"
    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$tmp/ledger-gitconfig"
        : > "$GIT_CONFIG_GLOBAL"
        cd "$dir" || exit 1
        git init -q --template= -b main .
        git config user.name 'Selftest'
        git config user.email 'selftest@example.invalid'
        printf 'one\n' > a.txt
        printf 'crlf\r\n' > b.crlf
        printf '*.crlf text\n' > .gitattributes
        ln -s a.txt link.txt 2>/dev/null || true
        git add a.txt b.crlf .gitattributes 2>/dev/null
        [ ! -L link.txt ] || git add link.txt 2>/dev/null
        git commit -q -m 'initial'
        printf 'modified\n' >> a.txt
        printf 'untracked\n' > c.txt

        # Reference per-file baseline
        (
            set -o pipefail
            git ls-files -s -z | while IFS= read -r -d '' entry; do
                meta="${entry%%$'\t'*}"
                path="${entry#*$'\t'}"
                read -r mode blob _ <<< "$meta"
                printf 'I %s %s\n' "$blob" "$path"
            done || exit 1
            { git ls-files -z && git ls-files -z -o --exclude-standard; } \
                | LC_ALL=C sort -zu \
                | while IFS= read -r -d '' path; do
                    if [ -L "$path" ]; then
                        blob="$(printf '%s' "$(readlink -- "$path")" | git hash-object --stdin)" || exit 1
                    elif [ -f "$path" ]; then
                        blob="$(git hash-object -- "$path")" || exit 1
                    else
                        continue
                    fi
                    printf 'W %s %s\n' "$blob" "$path"
                done
        ) > "$tmp/ledger.expected"

        e2e_file_state_ledger "$dir" > "$tmp/ledger.actual"
    )
    cmp -s "$tmp/ledger.expected" "$tmp/ledger.actual"
}
check 'e2e_file_state_ledger matches per-file baseline byte for byte' file_state_ledger_parity

remote_detection_exact() {
    local cmd_remotes=() drift_remotes=()
    local cmd category setup scenario expected guide case_name steps
    while IFS=$'\t' read -r cmd category setup scenario expected guide; do
        [ "$cmd" = command ] && continue
        if e2e_needs_remote "$cmd" "$setup" "$scenario"; then
            cmd_remotes+=("$cmd")
        fi
    done < "$(e2e_commands_file)"
    while IFS=$'\t' read -r case_name expected steps; do
        [ "$case_name" = case ] && continue
        if e2e_needs_remote "$case_name" "" "$steps"; then
            drift_remotes+=("$case_name")
        fi
    done < "$(e2e_drift_file)"
    [ "${cmd_remotes[*]}" = "clone fetch fetch-pack ls-remote pull push remote request-pull send-pack" ] \
        && [ "${drift_remotes[*]}" = "pull-push-local-remote" ]
}
check 'e2e_needs_remote matches the exact 9 command rows and 1 drift row' remote_detection_exact

parallel_assembly_deterministic() {
    local pdir="$tmp/parallel"
    mkdir -p "$pdir/scripts/experiment-2"
    cat > "$pdir/scripts/experiment-2/commands.tsv" <<'TSV'
command	category	setup	scenario	expected	guide
alpha	inspect	-	sleep 0.08	0	-
beta	inspect	-	sleep 0.04	0	-
gamma	inspect	-	sleep 0.01	0	-
delta	inspect	-	fail-row	0	-
TSV
    cat > "$pdir/scripts/experiment-2/drift.tsv" <<'TSV'
case	expected	steps
drift-slow	rule slow	sleep 0.06
drift-fast	rule fast	sleep 0.01
drift-fail	rule fail	fail-row
TSV
    run_fake_matrix() {
        local jobs="$1" out="$2"
        (
            E2E_ROOT="$pdir"
            E2E_WORK="$pdir/work-j$jobs"
            E2E_JOBS="$jobs"
            E2E_COMMAND_RESULTS=()
            E2E_DRIFT_RESULTS=()
            E2E_COMMAND_SAME_OR_DOCUMENTED=0
            E2E_COMMAND_FAILURES=0
            E2E_DRIFT_FAILURES=0
            mkdir -p "$E2E_WORK/rows/commands" "$E2E_WORK/rows/drift"
            e2e_command_available() { return 0; }
            e2e_run_command_row() {
                local line="$1" index="$2" cmd category setup scenario expected guide row status record
                IFS=$'\t' read -r cmd category setup scenario expected guide <<< "$line"
                row="$E2E_WORK/rows/commands/$(printf '%03d' "$index")-$cmd"
                mkdir -p "$row"
                case "$scenario" in
                    sleep*) $scenario; status=ok; record="$cmd|$category|same as plain Git|ok-$index" ;;
                    *) status=fail; record="$cmd|$category|failure|failed-$index" ;;
                esac
                printf '%s\n' "$record" > "$row/result.line"
                printf '%s\n' "$status" > "$row/result.status"
                if [ "$status" = ok ]; then
                    E2E_COMMAND_SAME_OR_DOCUMENTED=$((E2E_COMMAND_SAME_OR_DOCUMENTED + 1))
                else
                    E2E_COMMAND_FAILURES=$((E2E_COMMAND_FAILURES + 1))
                fi
                E2E_COMMAND_RESULTS+=("$record")
            }
            e2e_run_drift_row() {
                local line="$1" index="$2" case_name expected steps row status record
                IFS=$'\t' read -r case_name expected steps <<< "$line"
                row="$E2E_WORK/rows/drift/$(printf '%03d' "$index")-$case_name"
                mkdir -p "$row"
                case "$steps" in
                    sleep*) $steps; status=ok; record="$case_name|$expected|pass|ok-$index" ;;
                    *) status=fail; record="$case_name|$expected|failure|failed-$index" ;;
                esac
                printf '%s\n' "$record" > "$row/result.line"
                printf '%s\n' "$status" > "$row/result.status"
                if [ "$status" != ok ]; then
                    E2E_DRIFT_FAILURES=$((E2E_DRIFT_FAILURES + 1))
                fi
                E2E_DRIFT_RESULTS+=("$record")
            }
            e2e_run_command_matrix >/dev/null
            e2e_run_drift_matrix >/dev/null
            {
                printf 'CMD_OK=%d CMD_FAIL=%d DRIFT_FAIL=%d\n' "$E2E_COMMAND_SAME_OR_DOCUMENTED" "$E2E_COMMAND_FAILURES" "$E2E_DRIFT_FAILURES"
                printf 'CMD:%s\n' "${E2E_COMMAND_RESULTS[@]}"
                printf 'DRIFT:%s\n' "${E2E_DRIFT_RESULTS[@]}"
            } > "$out"
        )
    }
    run_fake_matrix 1 "$pdir/out-j1"
    run_fake_matrix 4 "$pdir/out-j4"
    cmp -s "$pdir/out-j1" "$pdir/out-j4" \
        && grep -q '^CMD_OK=3 CMD_FAIL=1 DRIFT_FAIL=1$' "$pdir/out-j4"
}
check 'parallel matrix execution assembles results in deterministic TSV order' parallel_assembly_deterministic

validate_tables_checks() {
    local vdir="$tmp/validate-tables"
    mkdir -p "$vdir/scripts/experiment-2" "$vdir/bin"
    cat > "$vdir/bin/git" <<'SH'
#!/bin/sh
if [ "${1:-}" = "--list-cmds=main" ]; then
    printf 'add,status\n'
    exit 0
fi
exit 1
SH
    chmod +x "$vdir/bin/git"
    cat > "$vdir/bin/git-fail" <<'SH'
#!/bin/sh
exit 1
SH
    chmod +x "$vdir/bin/git-fail"

    write_valid_tables() {
        cat > "$vdir/scripts/experiment-2/commands.tsv" <<'TSV'
command	category	setup	scenario	expected	guide
add	change	-	git add a	0	-
status	inspect	-	git status	0	-
zebra	inspect	-	git zebra	0	-
alpha	inspect	-	git alpha	0	-
TSV
        cat > "$vdir/scripts/experiment-2/drift.tsv" <<'TSV'
case	expected	steps
case-one	rule one	true
TSV
    }

    # Valid tables populate E2E_GIT_INVENTORY (reused without re-invoking git)
    # and sort E2E_SKIPPED_COMMANDS with space delimiters.
    write_valid_tables
    (
        E2E_ROOT="$vdir"
        E2E_GIT_BIN="$vdir/bin/git"
        unset E2E_GIT_INVENTORY E2E_SKIPPED_COMMANDS
        e2e_validate_tables >/dev/null 2>&1 || exit 1
        [ -n "${E2E_GIT_INVENTORY:-}" ] || exit 1
        [ "${E2E_SKIPPED_COMMANDS:-}" = "alpha zebra " ] || exit 1
        E2E_GIT_BIN="$vdir/bin/git-fail"
        e2e_command_available add || exit 1
        ! e2e_command_available zebra || exit 1
    ) || return 1

    # Malformed commands.tsv header
    write_valid_tables
    sed '1s/^command/cmd/' "$vdir/scripts/experiment-2/commands.tsv" > "$vdir/scripts/experiment-2/commands.tsv.tmp"
    mv "$vdir/scripts/experiment-2/commands.tsv.tmp" "$vdir/scripts/experiment-2/commands.tsv"
    (
        E2E_ROOT="$vdir"
        E2E_GIT_BIN="$vdir/bin/git"
        err="$(e2e_validate_tables 2>&1 >/dev/null)" && exit 1
        printf '%s\n' "$err" | grep -q 'commands.tsv must have a header'
    ) || return 1

    # Malformed drift.tsv header
    write_valid_tables
    sed '1s/^case/name/' "$vdir/scripts/experiment-2/drift.tsv" > "$vdir/scripts/experiment-2/drift.tsv.tmp"
    mv "$vdir/scripts/experiment-2/drift.tsv.tmp" "$vdir/scripts/experiment-2/drift.tsv"
    (
        E2E_ROOT="$vdir"
        E2E_GIT_BIN="$vdir/bin/git"
        err="$(e2e_validate_tables 2>&1 >/dev/null)" && exit 1
        printf '%s\n' "$err" | grep -q 'drift.tsv must have a header'
    ) || return 1

    # Duplicate command and drift case rows
    write_valid_tables
    printf 'add\tchange\t-\tgit add b\t0\t-\n' >> "$vdir/scripts/experiment-2/commands.tsv"
    printf 'case-one\trule dup\ttrue\n' >> "$vdir/scripts/experiment-2/drift.tsv"
    (
        E2E_ROOT="$vdir"
        E2E_GIT_BIN="$vdir/bin/git"
        err="$(e2e_validate_tables 2>&1 >/dev/null)" && exit 1
        printf '%s\n' "$err" | grep -q 'commands.tsv has duplicate command rows: add ' || exit 1
        printf '%s\n' "$err" | grep -q 'drift.tsv has duplicate case rows: case-one ' || exit 1
    ) || return 1

    # Unknown category
    write_valid_tables
    printf 'bogus\tunknown\t-\tgit bogus\t0\t-\n' >> "$vdir/scripts/experiment-2/commands.tsv"
    (
        E2E_ROOT="$vdir"
        E2E_GIT_BIN="$vdir/bin/git"
        err="$(e2e_validate_tables 2>&1 >/dev/null)" && exit 1
        printf '%s\n' "$err" | grep -q 'unknown category: bogus '
    ) || return 1

    # Empty fields in commands.tsv and drift.tsv
    write_valid_tables
    printf 'empty-scen\tinspect\t-\t\t0\t-\n' >> "$vdir/scripts/experiment-2/commands.tsv"
    printf 'empty-steps\trule empty\t\n' >> "$vdir/scripts/experiment-2/drift.tsv"
    (
        E2E_ROOT="$vdir"
        E2E_GIT_BIN="$vdir/bin/git"
        err="$(e2e_validate_tables 2>&1 >/dev/null)" && exit 1
        printf '%s\n' "$err" | grep -q 'empty command, scenario or guide field' || exit 1
        printf '%s\n' "$err" | grep -q 'empty case, expected rule or steps field' || exit 1
    ) || return 1

    # Invalid exit code (> 255)
    write_valid_tables
    printf 'bad-exit\tinspect\t-\tgit status\t256\t-\n' >> "$vdir/scripts/experiment-2/commands.tsv"
    (
        E2E_ROOT="$vdir"
        E2E_GIT_BIN="$vdir/bin/git"
        err="$(e2e_validate_tables 2>&1 >/dev/null)" && exit 1
        printf '%s\n' "$err" | grep -q 'not an integer from 0 to 255'
    ) || return 1

    # Failing e2e_git_commands leaves E2E_GIT_INVENTORY unset and returns non-zero
    write_valid_tables
    (
        E2E_ROOT="$vdir"
        E2E_GIT_BIN="$vdir/bin/git-fail"
        E2E_GIT_INVENTORY="stale"
        e2e_validate_tables >/dev/null 2>&1 && exit 1
        [ -z "${E2E_GIT_INVENTORY:-}" ]
    ) || return 1
}
check 'e2e_validate_tables caches Git inventory and rejects malformed tables' validate_tables_checks

postchecks_fsck_guard() {
    local dir="$tmp/fsck-guard" real_git
    mkdir -p "$dir/bin" "$dir/base-colocated" "$dir/base-plain"
    real_git="$(type -P "${ORD_GIT:-git}")" || return 1

    cat > "$dir/bin/git" <<EOF
#!/bin/sh
if [ "\${1:-}" = "fsck" ]; then
    printf '%s\n' "\$PWD" >> "\$FSCK_LOG"
fi
exec "$real_git" "\$@"
EOF
    chmod +x "$dir/bin/git"

    (
        export E2E_WORK="$dir"
        export E2E_GIT_BIN="$real_git"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"

        git init -q --template= -b main "$dir/base-colocated"
        git -C "$dir/base-colocated" config user.name 'Selftest'
        git -C "$dir/base-colocated" config user.email 'selftest@example.invalid'
        printf 'hello\n' > "$dir/base-colocated/README.md"
        git -C "$dir/base-colocated" add README.md
        git -C "$dir/base-colocated" commit -q -m 'base'
        cp -a "$dir/base-colocated/." "$dir/base-plain/"

        # Direct caller with E2E_FIND_HAS_PRINTF unset must probe and populate it.
        (
            unset E2E_FIND_HAS_PRINTF
            e2e_capture_objects_fingerprint "$dir/base-colocated" "$dir/probe.objects" || exit 1
            [ "${E2E_FIND_HAS_PRINTF:-}" = "0" ] || [ "${E2E_FIND_HAS_PRINTF:-}" = "1" ] || exit 1
        ) || exit 1

        # Build a packed base fixture as well to verify in-place packfile mutation detection.
        mkdir -p "$dir/packed-colocated" "$dir/packed-plain"
        cp -a "$dir/base-colocated/." "$dir/packed-colocated/"
        git -C "$dir/packed-colocated" repack -a -d -q
        cp -a "$dir/packed-colocated/." "$dir/packed-plain/"

        local modes=(0)
        e2e_probe_find_printf
        if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
            modes=(1 0)
        fi

        local mode
        for mode in "${modes[@]}"; do
            E2E_FIND_HAS_PRINTF="$mode"
            export E2E_FIND_HAS_PRINTF

            E2E_BASE_COLOCATED="$dir/base-colocated"
            E2E_BASE_PLAIN="$dir/base-plain"
            e2e_capture_base_fingerprints || exit 1

            run_case() {
                local name="$1" category="$2" setup="$3" guide="$4" mutate="$5" expect_problems="${6:-0}"
                local row="$dir/row-m${mode}-$name"
                mkdir -p "$row"
                cp -a "$E2E_BASE_COLOCATED" "$row/colocated"
                cp -a "$E2E_BASE_PLAIN" "$row/plain"
                case "$mutate" in
                    ref)
                        git -C "$row/colocated" update-ref refs/heads/extra HEAD
                        ;;
                    object)
                        printf 'extra loose object\n' | git -C "$row/colocated" hash-object -w --stdin >/dev/null
                        ;;
                    loose-modify)
                        local loose_obj
                        loose_obj="$(find "$row/colocated/.git/objects" -mindepth 2 -maxdepth 2 -type f | head -n 1)"
                        [ -n "$loose_obj" ] || return 1
                        chmod u+w "$loose_obj"
                        printf 'corrupted loose object\n' > "$loose_obj"
                        ;;
                    symlink)
                        ln -s target-a "$row/colocated/.git/objects/extra-link"
                        ;;
                    pack-modify)
                        local pack_file
                        pack_file="$(find "$row/colocated/.git/objects/pack" -maxdepth 1 -name '*.pack' -type f | head -n 1)"
                        [ -n "$pack_file" ] || return 1
                        touch -r "$pack_file" "$row/pack.mtime"
                        chmod u+w "$pack_file"
                        # Flip the first byte ('P' -> 'Q') in-place while preserving size and mtime.
                        printf 'Q' | dd of="$pack_file" bs=1 seek=0 count=1 conv=notrunc 2>/dev/null
                        touch -r "$row/pack.mtime" "$pack_file"
                        ;;
                esac
                e2e_capture_state "$row/colocated" "$row/state-colocated" || return 1
                e2e_capture_state "$row/plain" "$row/state-plain" || return 1
                : > "$row/fsck.log"
                E2E_ROW_PROBLEMS=()
                E2E_ROW_NOTES=()
                E2E_GIT_BIN="$dir/bin/git" FSCK_LOG="$row/fsck.log" \
                    e2e_run_postchecks "$row" "$row/colocated" "$row/plain" "$category" "$guide" "$setup"
                if [ "$expect_problems" = "0" ]; then
                    [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ] || return 1
                else
                    [ "${#E2E_ROW_PROBLEMS[@]}" -gt 0 ] || return 1
                fi
                wc -l < "$row/fsck.log" | tr -d ' '
            }

            [ "$(run_case inspect-unchanged inspect - - none)" = "0" ] || exit 1
            [ "$(run_case helper-unchanged helper - - none)" = "0" ] || exit 1
            [ "$(run_case service-unchanged service - - none)" = "0" ] || exit 1
            [ "$(run_case inspect-custom-setup inspect prepare_tag - none)" = "2" ] || exit 1
            [ "$(run_case change-unchanged change - '#doc' none)" = "2" ] || exit 1
            [ "$(run_case inspect-ref-changed inspect - - ref)" = "2" ] || exit 1
            [ "$(run_case inspect-obj-changed inspect - - object)" = "2" ] || exit 1
            [ "$(run_case inspect-loose-modified inspect - - loose-modify 1)" = "2" ] || exit 1
            [ "$(run_case inspect-symlink-added inspect - - symlink)" = "2" ] || exit 1

            # Verify symlink target change (same target length) changes the objects fingerprint.
            local sym_repo="$dir/sym-m${mode}"
            cp -a "$dir/base-colocated" "$sym_repo"
            ln -s target-aaa "$sym_repo/.git/objects/extra-link"
            e2e_capture_objects_fingerprint "$sym_repo" "$dir/sym-m${mode}-a.objects" || exit 1
            ln -sfn target-bbb "$sym_repo/.git/objects/extra-link"
            e2e_capture_objects_fingerprint "$sym_repo" "$dir/sym-m${mode}-b.objects" || exit 1
            ! cmp -s "$dir/sym-m${mode}-a.objects" "$dir/sym-m${mode}-b.objects" || exit 1

            # Verify packed fixture skips fsck when unchanged and runs fsck on in-place packfile corruption.
            E2E_BASE_COLOCATED="$dir/packed-colocated"
            E2E_BASE_PLAIN="$dir/packed-plain"
            e2e_capture_base_fingerprints || exit 1
            [ "$(run_case packed-unchanged inspect - - none)" = "0" ] || exit 1
            [ "$(run_case packed-mutated inspect - - pack-modify 1)" = "2" ] || exit 1
        done
    )
}
check 'e2e_run_postchecks skips fsck only on unchanged inspect/helper/service rows' postchecks_fsck_guard

retained_blobs_parity() {
    local dir="$tmp/retained-blobs"
    local row="$dir/row"
    mkdir -p "$dir/sub" "$dir/main" "$row"
    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"

        git init -q --template= -b main "$dir/sub"
        git -C "$dir/sub" config user.name 'Selftest'
        git -C "$dir/sub" config user.email 'selftest@example.invalid'
        printf 's1\n' > "$dir/sub/f.txt"
        git -C "$dir/sub" add f.txt
        git -C "$dir/sub" commit -q -m 's1'
        s1="$(git -C "$dir/sub" rev-parse HEAD)"
        printf 's2\n' > "$dir/sub/f.txt"
        git -C "$dir/sub" add f.txt
        git -C "$dir/sub" commit -q -m 's2'
        s2="$(git -C "$dir/sub" rev-parse HEAD)"
        printf 's3\n' > "$dir/sub/f.txt"
        git -C "$dir/sub" add f.txt
        git -C "$dir/sub" commit -q -m 's3'
        s3="$(git -C "$dir/sub" rev-parse HEAD)"

        git init -q --template= -b main "$dir/main"
        git -C "$dir/main" config user.name 'Selftest'
        git -C "$dir/main" config user.email 'selftest@example.invalid'
        printf 'root\n' > "$dir/main/a.txt"
        git -C "$dir/main" add a.txt
        git -C "$dir/main" update-index --add --cacheinfo "160000,$s1,nested/dir/mod"
        git -C "$dir/main" commit -q -m 'root with gitlink'
        root_c="$(git -C "$dir/main" rev-parse HEAD)"

        git -C "$dir/main" checkout -q -b feat
        git -C "$dir/main" update-index --add --cacheinfo "160000,$s2,nested/dir/mod"
        git -C "$dir/main" commit -q -m 'feat gitlink s2'

        git -C "$dir/main" checkout -q main
        printf 'main2\n' > "$dir/main/b.txt"
        git -C "$dir/main" add b.txt
        git -C "$dir/main" commit -q -m 'main b'
        git -C "$dir/main" merge -q --no-commit --no-ff feat >/dev/null 2>&1
        git -C "$dir/main" update-index --add --cacheinfo "160000,$s3,nested/dir/mod"
        git -C "$dir/main" commit -q -m 'merge with gitlink s3'

        # Unreachable local commit still in .git/objects
        git -C "$dir/main" checkout -q -b temp-local
        printf 'unreachable local\n' > "$dir/main/local.txt"
        git -C "$dir/main" add local.txt
        git -C "$dir/main" commit -q -m 'unreachable local'
        local_c="$(git -C "$dir/main" rev-parse HEAD)"
        git -C "$dir/main" checkout -q main
        git -C "$dir/main" branch -q -D temp-local >/dev/null

        # Recovered commit present only in recovery-copy
        cp -a "$dir/main" "$row/recovery-copy"
        printf 'recovered content\n' > "$row/recovery-copy/recovered.txt"
        git -C "$row/recovery-copy" add recovered.txt
        git -C "$row/recovery-copy" commit -q -m 'recovered commit'
        rec_c="$(git -C "$row/recovery-copy" rev-parse HEAD)"

        printf '%s\n' "$root_c" > "$row/reachable-after"
        printf '1111111111111111111111111111111111111111\n' > "$row/missing-commits"
        printf '%s\n' "$rec_c" > "$row/recovered-commits"
        printf '%s\n%s\n%s\n%s\n2222222222222222222222222222222222222222\n' \
            "$root_c" "$local_c" "$rec_c" "1111111111111111111111111111111111111111" \
            > "$row/commits-union"
        printf 'W 3333333333333333333333333333333333333333 after sync.txt\n' > "$row/file-states-after-sync"

        # Reference per-commit ls-tree + grep baseline
        (
            set -o pipefail
            cd "$dir/main" || exit 1
            {
                git rev-list --objects --all | cut -d ' ' -f1 || exit 1
                git rev-list --all | while IFS= read -r c; do
                    git ls-tree -r "$c" | awk '$2 == "commit" { print $3 }' || exit 1
                done || exit 1
                awk '{ print $2 }' "$row/file-states-after-sync" || exit 1
                while IFS= read -r c; do
                    [ -n "$c" ] || continue
                    grep -Fqx "$c" "$row/reachable-after" 2>/dev/null && continue
                    grep -Fqx "$c" "$row/missing-commits" 2>/dev/null && continue
                    if grep -Fqx "$c" "$row/recovered-commits" 2>/dev/null; then
                        git -C "$row/recovery-copy" ls-tree -r --full-tree "$c" | awk '{ print $3 }' || exit 1
                    else
                        git cat-file -e "$c^{commit}" 2>/dev/null || continue
                        git ls-tree -r --full-tree "$c" | awk '{ print $3 }' || exit 1
                    fi
                done < "$row/commits-union"
            } | LC_ALL=C sort -u
        ) > "$row/retained.expected"

        e2e_retained_blobs "$dir/main" "$row" "$row/retained.actual" || exit 1
        cmp -s "$row/retained.expected" "$row/retained.actual"
    )
}
check 'e2e_retained_blobs matches per-commit ls-tree and grep baseline byte for byte' retained_blobs_parity

file_state_retention_parity() {
    local dir="$tmp/file-state-retention"
    local row="$dir/row"
    mkdir -p "$dir/repo" "$row"
    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"

        # Empty retained-blobs file preserves all entries including spaces in paths
        : > "$dir/empty-retained"
        cat > "$dir/states" <<'EOF'
I aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa staged file.txt
W bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb dir/with  two spaces.txt
W cccccccccccccccccccccccccccccccccccccccc plain.txt
EOF
        e2e_filter_unretained_file_states "$dir/empty-retained" "$dir/states" "$dir/out-empty" || exit 1
        cmp -s "$dir/states" "$dir/out-empty" || exit 1

        # Partial retained-blobs filters only matching blob IDs
        printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n' > "$dir/partial-retained"
        cat > "$dir/expected-partial" <<'EOF'
I aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa staged file.txt
W cccccccccccccccccccccccccccccccccccccccc plain.txt
EOF
        e2e_filter_unretained_file_states "$dir/partial-retained" "$dir/states" "$dir/out-partial" || exit 1
        cmp -s "$dir/expected-partial" "$dir/out-partial" || exit 1

        # End-to-end e2e_check_file_state_retention with rescue pass and spaces in paths
        git init -q --template= -b main "$dir/repo"
        git -C "$dir/repo" config user.name 'Selftest'
        git -C "$dir/repo" config user.email 'selftest@example.invalid'
        printf 'kept\n' > "$dir/repo/kept.txt"
        git -C "$dir/repo" add kept.txt
        git -C "$dir/repo" commit -q -m 'kept'
        kept_blob="$(git -C "$dir/repo" hash-object "$dir/repo/kept.txt")"

        cat > "$row/file-states-before" <<EOF
I $kept_blob kept.txt
W 1111111111111111111111111111111111111111 rescued with spaces.txt
W 2222222222222222222222222222222222222222 lost with spaces.txt
EOF
        : > "$row/file-states-after-steps"

        e2e_rescue_retained_blobs() {
            printf '1111111111111111111111111111111111111111\n' > "$3"
        }
        E2E_ROW_PROBLEMS=()
        E2E_ROW_NOTES=()
        e2e_check_file_state_retention "$dir/repo" "$row"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ] || exit 1
        [ "$(cat "$row/lost-file-states")" = "W 2222222222222222222222222222222222222222 lost with spaces.txt" ] || exit 1
        printf '%s\n' "${E2E_ROW_PROBLEMS[0]}" | grep -Fq '1 file state(s)' || exit 1
        printf '%s\n' "${E2E_ROW_PROBLEMS[0]}" | grep -Fq 'working lost with spaces.txt (2222222222222222222222222222222222222222)'
    )
}
check 'e2e_check_file_state_retention reports identical lost states with empty retained sets and spaces' file_state_retention_parity

md_escape_parity() {
    local mdir="$tmp/md-escape"
    mkdir -p "$mdir"

    baseline_md_escape() {
        printf '%s' "$1" | tr '\n' ' ' | sed 's/|/\\|/g'
    }

    local cases=(
        ""
        "plain text without specials"
        "a|b||c|"
        "|leading-and-trailing|"
        'back\slash\and\|escaped\\|pipe'
        $'line1\nline2\nline3'
        $'crlf1\r\ncrlf2\r\n'
        $'trailing-lf\n'
        $'double-trailing-lf\n\n'
        'ampersand & pipe | both &|&'
        '$HOME `cmd` $(echo x) * ? [a-z] '\''single'\'' "double" %s %d ; < >'
    )
    local val
    for val in "${cases[@]}"; do
        baseline_md_escape "$val" > "$mdir/base.out"
        e2e_md_escape "$val" > "$mdir/fn.out"
        e2e_md_escape_var "$val"
        printf '%s' "$E2E_MD_ESCAPED" > "$mdir/var.out"
        cmp -s "$mdir/base.out" "$mdir/fn.out" || return 1
        cmp -s "$mdir/base.out" "$mdir/var.out" || return 1
    done

    # Full e2e_write_platform_section parity against the baseline tr | sed pipeline
    (
        E2E_GIT_BIN="$mdir/fake-git"
        cat > "$E2E_GIT_BIN" <<'SH'
#!/bin/sh
printf 'git version 2.45.0\n'
SH
        chmod +x "$E2E_GIT_BIN"
        e2e_platform() { printf 'linux'; }
        e2e_machine_text() {
            printf 'CPU | Foo\\Bar & Baz\r\n8 logical processors; Linux\n'
        }
        E2E_SKIPPED_COMMANDS=$'cmd-a|cmd-b\ncmd-c '
        E2E_COMMAND_SAME_OR_DOCUMENTED=2
        E2E_DRIFT_FAILURES=0
        E2E_IDE_FAILURES=0
        E2E_COMMAND_RESULTS=(
            'status|inspect|same as plain Git|clean output with a|b & c\d'
            'log|inspect|documented|nested|pipes||and $HOME `tick` *'
        )
        E2E_DRIFT_RESULTS=(
            'drift-case|rule a&b|pass|evidence|with|pipes\and\slashes'
        )
        E2E_IDE_RESULTS=(
            'vscode|pass|replayed|ok & clean'
            'jetbrains|not captured|pending|manual\session'
        )

        e2e_write_platform_section "$mdir/section.actual" '2026-01-01T00:00:00Z' 'PASS: all rows ok'

        # Reference baseline using the original tr | sed pipeline
        local git_version platform machine title total same_count row cmd category result evidence case_name expected ide
        git_version="$("$E2E_GIT_BIN" version 2>/dev/null || printf 'unknown Git')"
        platform="$(e2e_platform)"
        machine="$(e2e_machine_text)"
        total="${#E2E_COMMAND_RESULTS[@]}"
        same_count="$E2E_COMMAND_SAME_OR_DOCUMENTED"
        title='Linux'
        {
            printf '## %s\n\n' "$title"
            printf -- '- Generated: `%s`\n' '2026-01-01T00:00:00Z'
            printf -- '- Git: `%s`\n' "$git_version"
            printf -- '- Platform: `%s`\n' "$platform"
            printf -- '- Machine: %s\n' "$(baseline_md_escape "$machine")"
            if [ -n "${E2E_SKIPPED_COMMANDS:-}" ]; then
                printf -- '- Rows not planned because this Git does not list them: `%s`\n' "$(baseline_md_escape "$E2E_SKIPPED_COMMANDS")"
            fi
            printf '\n### Pass bar\n\n%s.\n\n' 'PASS: all rows ok'
            printf 'Command rows passing as same or documented: %d of %d. Drift failures: %d. IDE replay failures: %d.\n\n' "$same_count" "$total" "$E2E_DRIFT_FAILURES" "$E2E_IDE_FAILURES"
            printf '### Command matrix\n\n'
            printf '| Command | Category | Result | Evidence |\n| --- | --- | --- | --- |\n'
            for row in "${E2E_COMMAND_RESULTS[@]}"; do
                IFS='|' read -r cmd category result evidence <<< "$row"
                printf '| `%s` | %s | %s | %s |\n' "$cmd" "$(baseline_md_escape "$category")" "$(baseline_md_escape "$result")" "$(baseline_md_escape "$evidence")"
            done
            printf '\n### Drift matrix\n\n'
            printf '| Case | Expected rule | Result | Evidence |\n| --- | --- | --- | --- |\n'
            for row in "${E2E_DRIFT_RESULTS[@]}"; do
                IFS='|' read -r case_name expected result evidence <<< "$row"
                printf '| `%s` | %s | %s | %s |\n' "$case_name" "$(baseline_md_escape "$expected")" "$(baseline_md_escape "$result")" "$(baseline_md_escape "$evidence")"
            done
            printf '\n### IDE replay\n\n'
            printf '| IDE | Result | Evidence |\n| --- | --- | --- |\n'
            for row in "${E2E_IDE_RESULTS[@]}"; do
                IFS='|' read -r ide result evidence <<< "$row"
                printf '| %s | %s | %s |\n' "$ide" "$(baseline_md_escape "$result")" "$(baseline_md_escape "$evidence")"
            done
            printf '\n'
        } > "$mdir/section.expected"
    ) || return 1
    cmp -s "$mdir/section.expected" "$mdir/section.actual"
}
check 'e2e_md_escape, e2e_md_escape_var, and e2e_write_platform_section match baseline byte for byte' md_escape_parity

if [ -n "$slow_pid" ]; then
    slow_scenario_times_out() {
        local rc=0 code
        wait "$slow_pid" || rc=$?
        slow_pid=""
        code="$(cat "$tmp/slow.code" 2>/dev/null || true)"
        [ "$rc" -eq 0 ] && [ "$code" = 124 ] && [ ! -e "$tmp/slow.out.started" ]
    }
    check 'a slow scenario times out with 124' slow_scenario_times_out
fi

if [ "$failures" -ne 0 ]; then
    printf 'experiment-2 self-test: %s failure(s)\n' "$failures" >&2
    exit 1
fi
printf 'experiment-2 self-test: all checks passed\n'
