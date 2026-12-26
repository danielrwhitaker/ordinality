# shellcheck shell=bash
# Resolve this file while it is being sourced; scenario timeout children source
# helpers.sh even when a unit test did not export E2E_ROOT.
E2E_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_LIB_PATH="$E2E_LIB_DIR/$(basename "${BASH_SOURCE[0]}")"
E2E_HELPERS_PATH="$E2E_LIB_DIR/helpers.sh"
# shellcheck source=scripts/experiment-2/helpers.sh
source "$E2E_HELPERS_PATH"
# Shared machinery for scripts/experiment-2.sh. The harness uses only bash,
# Git, a built ord binary, and ordinary POSIX userland tools available in Git
# for Windows' bash. Scenario and drift steps are trusted, repository-checked
# shell fragments; they are eval'd inside scratch repositories so one fragment
# can hold the several Git commands a real scenario needs.

E2E_ACTIVE_PIDS=()

e2e_log() {
    printf 'experiment-2: %s\n' "$*"
}

e2e_error() {
    printf 'experiment-2: %s\n' "$*" >&2
}

e2e_platform() {
    if e2e_is_windows; then
        printf 'windows'
    else
        printf 'linux'
    fi
}

e2e_commands_file() {
    printf '%s/scripts/experiment-2/commands.tsv' "$E2E_ROOT"
}

e2e_drift_file() {
    printf '%s/scripts/experiment-2/drift.tsv' "$E2E_ROOT"
}

e2e_git_commands() {
    "$E2E_GIT_BIN" --list-cmds=main 2>/dev/null \
        | tr ',' '\n' \
        | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
        | sed '/^$/d'
}

# Succeeds when the selected Git lists the command. commands.tsv is a union of
# the commands of every tested Git installation, so rows for commands this Git
# lacks are skipped rather than rejected. The inventory is cached per shell.
e2e_command_available() {
    if [ -z "${E2E_GIT_INVENTORY:-}" ]; then
        E2E_GIT_INVENTORY="$(e2e_git_commands)" || return 1
    fi
    case $'\n'"$E2E_GIT_INVENTORY"$'\n' in
        *$'\n'"$1"$'\n'*) return 0 ;;
    esac
    return 1
}

e2e_validate_tables() {
    local commands_file drift_file problems=0 git_ok=1 actual="" missing="" extra=""
    local cmd_report drift_report tag val
    commands_file="$(e2e_commands_file)"
    drift_file="$(e2e_drift_file)"
    [ -f "$commands_file" ] || { e2e_error "missing $commands_file"; return 1; }
    [ -f "$drift_file" ] || { e2e_error "missing $drift_file"; return 1; }

    if actual="$(e2e_git_commands)"; then
        E2E_GIT_INVENTORY="$actual"
    else
        unset E2E_GIT_INVENTORY
        actual=""
        git_ok=0
    fi

    cmd_report="$(LC_ALL=C E2E_ACTUAL="$actual" awk -F '\t' -v git_ok="$git_ok" '
        function sort_join(arr, n, trail,    i, j, key, out) {
            for (i = 2; i <= n; i++) {
                key = arr[i]
                j = i - 1
                while (j >= 1 && arr[j] > key) {
                    arr[j + 1] = arr[j]
                    j--
                }
                arr[j + 1] = key
            }
            out = ""
            for (i = 1; i <= n; i++) {
                out = (i == 1 ? arr[i] : out " " arr[i])
            }
            if (n > 0 && trail) out = out " "
            return out
        }
        NR == 1 {
            if ($0 != "command\tcategory\tsetup\tscenario\texpected\tguide") {
                shape = (shape == "" ? "header" : shape " header")
            }
            next
        }
        {
            if (NF != 6) {
                shape = (shape == "" ? FNR : shape " " FNR)
            }
            seen[$1]++
            if (seen[$1] == 2) {
                dups[++dup_n] = $1
            }
            if ($2 !~ /^(inspect|change|maintain|remote|service|setup|helper)$/) {
                cats = cats $1 " "
            }
            if ($1 == "" || $4 == "" || $6 == "") {
                empty_rows = empty_rows FNR " "
            }
            if ($5 !~ /^([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$/) {
                exit_rows = exit_rows FNR " "
            }
        }
        END {
            if (shape != "") printf "shape\t%s\n", shape
            if (dup_n > 0) printf "dup\t%s\n", sort_join(dups, dup_n, 1)
            if (cats != "") printf "cat\t%s\n", cats
            if (empty_rows != "") printf "empty\t%s\n", empty_rows
            if (exit_rows != "") printf "exit\t%s\n", exit_rows
            if (git_ok == 1) {
                n_act = split(ENVIRON["E2E_ACTUAL"], act_list, "\n")
                for (i = 1; i <= n_act; i++) {
                    if (act_list[i] != "") {
                        actual_set[act_list[i]] = 1
                    }
                }
                for (c in actual_set) {
                    if (!(c in seen)) {
                        miss[++miss_n] = c
                    }
                }
                for (c in seen) {
                    if (!(c in actual_set)) {
                        ext[++ext_n] = c
                    }
                }
                if (miss_n > 0) printf "missing\t%s\n", sort_join(miss, miss_n, 1)
                if (ext_n > 0) printf "extra\t%s\n", sort_join(ext, ext_n, 1)
            }
        }
    ' "$commands_file")"

    drift_report="$(LC_ALL=C awk -F '\t' '
        function sort_join(arr, n, trail,    i, j, key, out) {
            for (i = 2; i <= n; i++) {
                key = arr[i]
                j = i - 1
                while (j >= 1 && arr[j] > key) {
                    arr[j + 1] = arr[j]
                    j--
                }
                arr[j + 1] = key
            }
            out = ""
            for (i = 1; i <= n; i++) {
                out = (i == 1 ? arr[i] : out " " arr[i])
            }
            if (n > 0 && trail) out = out " "
            return out
        }
        NR == 1 {
            if ($0 != "case\texpected\tsteps") {
                shape = (shape == "" ? "header" : shape " header")
            }
            next
        }
        {
            if (NF != 3) {
                shape = (shape == "" ? FNR : shape " " FNR)
            }
            seen[$1]++
            if (seen[$1] == 2) {
                dups[++dup_n] = $1
            }
            if ($1 == "" || $2 == "" || $3 == "") {
                empty_rows = empty_rows FNR " "
            }
        }
        END {
            if (shape != "") printf "shape\t%s\n", shape
            if (dup_n > 0) printf "dup\t%s\n", sort_join(dups, dup_n, 1)
            if (empty_rows != "") printf "empty\t%s\n", empty_rows
        }
    ' "$drift_file")"

    if [ -n "$cmd_report" ]; then
        while IFS=$'\t' read -r tag val; do
            case "$tag" in
                shape)
                    e2e_error "commands.tsv must have a header and six tab-separated fields on every row (bad: $val)"
                    problems=1
                    ;;
                dup)
                    e2e_error "commands.tsv has duplicate command rows: $val"
                    problems=1
                    ;;
                cat)
                    e2e_error "commands.tsv has rows with an unknown category: $val"
                    problems=1
                    ;;
                empty)
                    e2e_error "commands.tsv has rows with an empty command, scenario or guide field: $val"
                    problems=1
                    ;;
                exit)
                    e2e_error "commands.tsv has rows whose expected exit status is not an integer from 0 to 255: $val"
                    problems=1
                    ;;
                missing) missing="$val" ;;
                extra) extra="$val" ;;
            esac
        done <<< "$cmd_report"
    fi

    if [ -n "$drift_report" ]; then
        while IFS=$'\t' read -r tag val; do
            case "$tag" in
                shape)
                    e2e_error "drift.tsv must have a header and three tab-separated fields on every row (bad: $val)"
                    problems=1
                    ;;
                dup)
                    e2e_error "drift.tsv has duplicate case rows: $val"
                    problems=1
                    ;;
                empty)
                    e2e_error "drift.tsv has rows with an empty case, expected rule or steps field: $val"
                    problems=1
                    ;;
            esac
        done <<< "$drift_report"
    fi

    if [ "$git_ok" -eq 0 ]; then
        e2e_error "could not list commands with $E2E_GIT_BIN --list-cmds=main"
        return 1
    fi
    if [ -n "$missing" ]; then
        e2e_error "commands.tsv is missing commands listed by this Git: $missing"
        problems=1
    fi
    E2E_SKIPPED_COMMANDS="$extra"
    if [ -n "$extra" ]; then
        e2e_log "commands.tsv rows not listed by this Git (not planned on this platform): $extra"
    fi
    return "$problems"
}

e2e_list_planned_rows() {
    local commands_file drift_file count cmd category setup scenario status guide case_name expected steps ide
    commands_file="$(e2e_commands_file)"
    drift_file="$(e2e_drift_file)"
    local rows="" row
    count=0
    while IFS=$'\t' read -r cmd category setup scenario status guide; do
        [ "$cmd" = "command" ] && continue
        e2e_command_available "$cmd" || continue
        count=$((count + 1))
        printf -v row '  %s\t%s\texpected=%s\tguide=%s\tsetup=%s\tscenario=%s\n' "$cmd" "$category" "$status" "$guide" "$setup" "$scenario"
        rows+="$row"
    done < "$commands_file"
    printf 'Command matrix rows (%d):\n' "$count"
    printf '%s' "$rows"
    count="$(($(wc -l < "$drift_file") - 1))"
    printf 'Drift matrix rows (%d):\n' "$count"
    while IFS=$'\t' read -r case_name expected steps; do
        [ "$case_name" = "case" ] && continue
        printf '  %s\trule=%s\tsteps=%s\n' "$case_name" "$expected" "$steps"
    done < "$drift_file"
    printf 'IDE replay rows:\n'
    for ide in vscode jetbrains; do
        if [ -f "$E2E_ROOT/scripts/experiment-2/ide/$ide.txt" ]; then
            printf '  %s\tcaptured list present\n' "$ide"
        else
            printf '  %s\tIDE lists not captured yet\n' "$ide"
        fi
    done
}

e2e_prepare_environment() {
    local work="$1"
    mkdir -p "$work/home" "$work/xdg" "$work/device-keys" "$work/sign-keys"
    chmod 700 "$work/device-keys" "$work/sign-keys" 2>/dev/null || true
    : > "$work/gitconfig"
    export HOME="$work/home"
    export XDG_CONFIG_HOME="$work/xdg"
    export GIT_CONFIG_GLOBAL="$work/gitconfig"
    export GIT_CONFIG_NOSYSTEM=1
    export GIT_TERMINAL_PROMPT=0
    export LC_ALL=C
    export GIT_AUTHOR_NAME='Experiment Two'
    export GIT_AUTHOR_EMAIL='experiment-two@example.invalid'
    export GIT_COMMITTER_NAME='Experiment Two'
    export GIT_COMMITTER_EMAIL='experiment-two@example.invalid'
    export GIT_AUTHOR_DATE='1700000000 +0000'
    export GIT_COMMITTER_DATE='1700000000 +0000'
    export PQVCS_KEY_DIR="$work/device-keys"
    export PQVCS_SIGN_KEY_DIR="$work/sign-keys"
    # E2E_GIT_BIN is already absolute (scripts/experiment-2.sh resolves it).
    # ord needs a native path on Windows.
    if e2e_is_windows && command -v cygpath >/dev/null 2>&1; then
        ORD_GIT="$(cygpath -w "$E2E_GIT_BIN")"
    else
        ORD_GIT="$E2E_GIT_BIN"
    fi
    export ORD_GIT
    export GIT_EDITOR=true
    unset VISUAL EDITOR
    unset ORD_AGENT_RUN
    unset ORD_AGENT_KEY
}

e2e_configure_repo_defaults() {
    local repo="$1"
    if e2e_is_windows; then
        # The installer defaults documented for Git for Windows. They are set
        # locally because the harness deliberately isolates global and system
        # config for reproducibility.
        git -C "$repo" config core.autocrlf true
        git -C "$repo" config core.filemode false
        git -C "$repo" config core.symlinks false
        git -C "$repo" config core.ignorecase true
    fi
}

e2e_write_fixture_files() {
    mkdir -p src/deep bin docs
    printf 'line one\nline two\n' > README.md
    printf 'alpha\nbeta\n' > src/app.txt
    printf 'deep text\n' > src/deep/file.txt
    printf '#!/bin/sh\necho experiment\n' > bin/run.sh
    chmod +x bin/run.sh 2>/dev/null || true
    printf 'ignored.tmp\n' > .gitignore
    printf '*.crlf text\n' > .gitattributes
    printf 'notes\n' > docs/notes.txt
    printf 'crlf one\ncrlf two\n' > sample.crlf
}

e2e_build_base_fixture() {
    local seed="$E2E_WORK/base-colocated"
    mkdir -p "$seed" || return 1
    git init -q --template= -b main "$seed" || return 1
    e2e_configure_repo_defaults "$seed" || return 1
    (
        set -e
        cd "$seed" || exit 1
        e2e_write_fixture_files
        "$E2E_ORD_BIN" init
        # Current master colocates explicitly; once init does it automatically
        # this command is a successful no-op ("already colocated").
        "$E2E_ORD_BIN" git colocate
        printf 'line three\n' >> README.md
        "$E2E_ORD_BIN" save -m 'experiment: README line three'
        printf 'gamma\n' >> src/app.txt
        "$E2E_ORD_BIN" save -m 'experiment: app gamma'
        git fsck --strict
        "$E2E_ORD_BIN" verify
    ) >"$E2E_WORK/base-fixture.log" 2>&1
}

# Single-quote one value for a generated POSIX shell script.
e2e_shell_single_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# Writes the cmd/PowerShell trampoline for a shell-script Git shim and prints
# the shim's native Windows path. Native ord.exe cannot execute a shebang or
# resolve a Git Bash path, and symlinks are not available in the Windows
# runner. PowerShell is used only to discover and validate ord's native PID,
# which it returns through a file. The batch file then invokes Git Bash itself
# with the standard handles inherited unchanged, so binary Git protocol bytes
# never pass through PowerShell's text output stream.
e2e_write_windows_launcher() {
    local script="$1" expected_ord="${2:-}" bash_path bat launcher
    command -v cygpath >/dev/null 2>&1 || return 1
    bash_path="$(cygpath -w "$(command -v bash)")" || return 1
    if [ -n "$expected_ord" ]; then
        expected_ord="$(cygpath -w "$expected_ord")" || return 1
    fi
    bat="$script.bat"
    launcher="$script-launcher.ps1"
    cat > "$launcher" <<'PSEOF'
$ErrorActionPreference = 'Stop'

function Get-LauncherProcess {
    param([int]$Id)
    $process = Get-CimInstance Win32_Process -Filter "ProcessId=$Id"
    if ($null -eq $process) { exit 95 }
    return $process
}

$cursor = $PID
$target = $null
for ($depth = 0; $depth -lt 12; $depth += 1) {
    $current = Get-LauncherProcess $cursor
    if ($null -eq $current.ParentProcessId) { exit 95 }
    $parent = Get-LauncherProcess ([int]$current.ParentProcessId)
    if ($parent.Name -ne 'cmd.exe') {
        $target = $parent
        break
    }
    $cursor = [int]$parent.ProcessId
}
if ($null -eq $target) { exit 95 }

function Normalize-LauncherPath {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return (($Text -replace '/', [string][char]92).Trim().ToLowerInvariant())
}

$expected = $env:E2E_EXPECTED_ORD
if ($expected) {
    $expectedPath = Normalize-LauncherPath $expected
    $executablePath = Normalize-LauncherPath ([string]$target.ExecutablePath)
    $commandLine = Normalize-LauncherPath ([string]$target.CommandLine)
    $quotedExpected = '"' + $expectedPath + '"'
    $matchesExecutable = ($executablePath -eq $expectedPath)
    $matchesCommand = $commandLine.StartsWith($expectedPath) -or $commandLine.StartsWith($quotedExpected)
    if (-not $matchesExecutable -and -not $matchesCommand) { exit 96 }
}

if (-not $env:E2E_LAUNCHER_PID_FILE) { exit 95 }
[System.IO.File]::WriteAllText($env:E2E_LAUNCHER_PID_FILE, [string]$target.ProcessId)
exit 0
PSEOF
    {
        printf '@echo off\r\n'
        printf 'setlocal\r\n'
        printf 'set "E2E_LAUNCHER_BASH=%s"\r\n' "$bash_path"
        printf 'set "E2E_LAUNCHER_SCRIPT=%s"\r\n' "$script"
        printf 'set "E2E_EXPECTED_ORD=%s"\r\n' "$expected_ord"
        printf 'set "E2E_LAUNCHER_PID_FILE=%%~dp0git-pid-%%RANDOM%%-%%RANDOM%%.txt"\r\n'
        printf 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%%~dp0%s" >NUL 2>&1 <NUL\r\n' "$(basename "$launcher")"
        printf 'if errorlevel 1 exit /b %%ERRORLEVEL%%\r\n'
        printf 'if not exist "%%E2E_LAUNCHER_PID_FILE%%" exit /b 95\r\n'
        printf 'for /f "usebackq delims=" %%%%P in ("%%E2E_LAUNCHER_PID_FILE%%") do set "E2E_ORD_TARGET_PID=%%%%P"\r\n'
        printf 'del /q "%%E2E_LAUNCHER_PID_FILE%%" >NUL 2>&1\r\n'
        printf 'if not defined E2E_ORD_TARGET_PID exit /b 95\r\n'
        printf '"%%E2E_LAUNCHER_BASH%%" --noprofile --norc "%%E2E_LAUNCHER_SCRIPT%%" %%*\r\n'
        printf 'set "E2E_LAUNCHER_STATUS=%%ERRORLEVEL%%"\r\n'
        printf 'endlocal & exit /b %%E2E_LAUNCHER_STATUS%%\r\n'
    } > "$bat" || return 1
    cygpath -w "$bat"
}

# Returns a path native ord can execute for a shell-script Git shim. On Linux
# that is the script itself. On Windows it must be the native .bat path; an
# MSYS path or an extensionless shell script is not executable by ord.exe.
e2e_launcher_for_script() {
    local script="$1" expected_ord="${2:-}"
    if e2e_is_windows; then
        e2e_write_windows_launcher "$script" "$expected_ord"
    else
        printf '%s' "$script"
    fi
}

create_export_fault_wrapper() {
    # Return a Git shim that kills its parent ord process at one externally
    # observable export boundary. The shim is not a mock: every Git call is
    # executed first when the crash point is after that call. `fired` proves
    # the intended boundary was reached, so an unrelated ord failure cannot be
    # mistaken for a successful injection.
    local point="$1"
    local dir="$EXPERIMENT_ROW/export-fault-$point" real script real_q point_q dir_q
    real="$(type -P "$E2E_GIT_BIN" 2>/dev/null || printf %s "$E2E_GIT_BIN")" || return 1
    real_q="$(e2e_shell_single_quote "$real")"
    point_q="$(e2e_shell_single_quote "$point")"
    dir_q="$(e2e_shell_single_quote "$dir")"
    mkdir -p "$dir" || return 1
    script="$dir/git"
    cat > "$script" <<EOF
#!/bin/sh
real=$real_q
point=$point_q
dir=$dir_q
ord_pid=\$PPID
args=" \$* "
is_update=0; is_head_write=0; is_write_tree=0; is_refresh=0; is_unmark=0

kill_ord_process() {
    # The Windows launcher discovers and validates ord's native PID. Use a
    # native process API for it: the MSYS kill builtin's PID namespace is not
    # the native Windows one. Without the launcher variable this script was
    # exec'd directly by ord, so PPID is ord on Linux.
    if [ -n "\${E2E_ORD_TARGET_PID:-}" ]; then
        E2E_KILL_TARGET="\$E2E_ORD_TARGET_PID" powershell.exe -NoProfile -NonInteractive -Command 'Stop-Process -Id ([int]\$env:E2E_KILL_TARGET) -Force' >/dev/null 2>&1 && return 0
        taskkill //PID "\$E2E_ORD_TARGET_PID" //F >/dev/null 2>&1 && return 0
        return 1
    fi
    kill -KILL "\$ord_pid" 2>/dev/null
}

mark_kill() {
    : > "\$dir/fired"
    if kill_ord_process; then
        : > "\$dir/kill-ok"
    else
        : > "\$dir/kill-failed"
    fi
}
case "\$args" in *" update-ref --stdin "*) is_update=1 ;; esac
case "\$args" in *" symbolic-ref -m "*) is_head_write=1 ;; esac
case "\$args" in *" write-tree"*) is_write_tree=1 ;; esac
case "\$args" in *" update-index "*" --refresh"*) is_refresh=1 ;; esac
case "\$args" in *" update-index "*" --no-skip-worktree "*) is_unmark=1 ;; esac

run_and_maybe_kill() {
    kill_it="\$1"
    shift
    "\$real" "\$@"
    status=\$?
    if [ "\$kill_it" = yes ]; then
        mark_kill
    fi
    exit "\$status"
}

start_oplog_killer() {
    before=\$(stat -c %s .ord/oplog 2>/dev/null || printf 0)
    (
        watch_iterations=0
        while [ "\$watch_iterations" -lt 2000 ]; do
            if [ -z "\${E2E_ORD_TARGET_PID:-}" ] && ! kill -0 "\$ord_pid" 2>/dev/null; then
                break
            fi
            now=\$(stat -c %s .ord/oplog 2>/dev/null || printf 0)
            if [ "\$now" != "\$before" ]; then
                mark_kill
                break
            fi
            watch_iterations=\$((watch_iterations + 1))
            sleep 0.005 2>/dev/null || sleep 1
        done
    ) >/dev/null 2>&1 &
}

if [ "\$is_update" -eq 1 ]; then
    case "\$point" in
        refs-written) run_and_maybe_kill yes "\$@" ;;
        head-written)
            "\$real" "\$@"
            status=\$?
            : > "\$dir/refs-done"
            exit "\$status"
            ;;
    esac
fi
if [ "\$is_head_write" -eq 1 ] && [ "\$point" = head-written ] && [ -f "\$dir/refs-done" ]; then
    run_and_maybe_kill yes "\$@"
fi
if [ "\$is_write_tree" -eq 1 ]; then
    case "\$point" in
        index-captured) run_and_maybe_kill yes "\$@" ;;
        rescue-recorded) start_oplog_killer ;;
    esac
fi
if [ "\$is_refresh" -eq 1 ] && [ "\$point" = index-done ]; then
    "\$real" "\$@"
    status=\$?
    : > "\$dir/refresh-done"
    exit "\$status"
fi
if [ "\$is_unmark" -eq 1 ] && [ "\$point" = index-done ] && [ -f "\$dir/refresh-done" ]; then
    run_and_maybe_kill yes "\$@"
fi
if [ "\$is_refresh" -eq 1 ]; then
    case "\$point" in
        operation-recorded) start_oplog_killer ;;
    esac
fi
exec "\$real" "\$@"
EOF
    chmod +x "$script" || return 1
    e2e_launcher_for_script "$script" "$E2E_ORD_BIN"
}

e2e_wait_for_kill_result() {
    local dir="$1" deadline now
    deadline=$(( $(date +%s) + 5 ))
    while :; do
        [ -f "$dir/kill-ok" ] && return 0
        [ -f "$dir/kill-failed" ] && return 1
        now="$(date +%s)"
        [ "$now" -ge "$deadline" ] && return 1
        sleep 0.05 2>/dev/null || sleep 1
    done
}

create_ref_injection_wrapper() {
    # Return a shim that behaves as Git except that, the first time the bridge
    # reaches its update-ref transaction, it first creates a Git-side commit.
    # The shim is therefore an external test hook: it injects drift after the
    # bridge's import/read phase and immediately before the ref transaction.
    local dir="$EXPERIMENT_ROW/ref-injector" real script real_q marker_q
    real="$(type -P "$E2E_GIT_BIN" 2>/dev/null || printf %s "$E2E_GIT_BIN")" || return 1
    real_q="$(e2e_shell_single_quote "$real")"
    marker_q="$(e2e_shell_single_quote "$dir/injected")"
    mkdir -p "$dir" || return 1
    script="$dir/git"
    cat > "$script" <<EOF
#!/bin/sh
real=$real_q
marker=$marker_q
if [ ! -f "\$marker" ]; then
    case " \$* " in
        *" update-ref "*)
            printf 'injected\\n' > injected-during-sync.txt
            "\$real" --git-dir=.git --work-tree=. add injected-during-sync.txt
            "\$real" --git-dir=.git --work-tree=. commit -q -m 'injected during ref transaction'
            : > "\$marker"
            ;;
    esac
fi
exec "\$real" "\$@"
EOF
    chmod +x "$script" || return 1
    e2e_launcher_for_script "$script"
}

e2e_strip_ord_from_plain() {
    local plain="$1"
    rm -rf "$plain/.ord" || return 1
    if [ -f "$plain/.git/info/exclude" ]; then
        awk '$0 != "/.ord/"' "$plain/.git/info/exclude" > "$plain/.git/info/exclude.experiment" || return 1
        mv "$plain/.git/info/exclude.experiment" "$plain/.git/info/exclude" || return 1
    fi
}

# Succeeds when a command or drift row touches the local bare remote (`origin`
# or `$EXPERIMENT_REMOTE`). The other 195 rows skip bare remote creation.
e2e_needs_remote() {
    local name="$1" setup="${2:-}" script="${3:-}"
    case "$name" in
        remote) return 0 ;;
    esac
    case "$setup $script" in
        *EXPERIMENT_REMOTE*|*origin*) return 0 ;;
    esac
    return 1
}

e2e_prepare_pair() {
    local row="$1" setup="$2" needs_remote="${3:-1}"
    local colocated="$row/colocated" plain="$row/plain"
    local remote_colocated="$row/remote-colocated.git" remote_plain="$row/remote-plain.git"
    mkdir -p "$row" || return 1
    cp -a "$E2E_BASE_COLOCATED" "$colocated" || return 1
    if [ "$setup" = "-" ] && [ -n "${E2E_BASE_PLAIN:-}" ] && [ -d "$E2E_BASE_PLAIN" ]; then
        cp -a "$E2E_BASE_PLAIN" "$plain" || return 1
    else
        if [ "$setup" != "-" ]; then
            local code
            code="$(e2e_run_eval "$colocated" "$setup" "$row/setup.out" "$row/setup.err" "" "$row" "")"
            if [ "$code" != 0 ]; then
                return 1
            fi
        fi
        cp -a "$colocated" "$plain" || return 1
        e2e_strip_ord_from_plain "$plain" || return 1
    fi
    if [ "$needs_remote" = 1 ]; then
        if [ "$setup" = "-" ] && [ -n "${E2E_BASE_REMOTE:-}" ] && [ -d "$E2E_BASE_REMOTE" ]; then
            cp -a "$E2E_BASE_REMOTE" "$remote_colocated" || return 1
        else
            git clone -q --bare "$colocated" "$remote_colocated" || return 1
        fi
        cp -a "$remote_colocated" "$remote_plain" || return 1
        git -C "$colocated" remote add origin "$remote_colocated" || return 1
        git -C "$plain" remote add origin "$remote_plain" || return 1
    fi
}

e2e_prepare_drift_repo() {
    local row="$1" needs_remote="${2:-1}"
    local repo="$row/colocated" remote="$row/remote.git"
    mkdir -p "$row" || return 1
    cp -a "$E2E_BASE_COLOCATED" "$repo" || return 1
    if [ "$needs_remote" = 1 ]; then
        if [ -n "${E2E_BASE_REMOTE:-}" ] && [ -d "$E2E_BASE_REMOTE" ]; then
            cp -a "$E2E_BASE_REMOTE" "$remote" || return 1
        else
            git clone -q --bare "$repo" "$remote" || return 1
        fi
        git -C "$repo" remote add origin "$remote" || return 1
    fi
}

e2e_default_jobs() {
    local n=""
    if command -v nproc >/dev/null 2>&1; then
        n="$(nproc 2>/dev/null || true)"
    elif command -v getconf >/dev/null 2>&1; then
        n="$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)"
    elif [ -n "${NUMBER_OF_PROCESSORS:-}" ]; then
        n="$NUMBER_OF_PROCESSORS"
    fi
    case "$n" in
        ''|*[!0-9]*) n=4 ;;
        *)
            case "$n" in
                *[!0]*) ;;
                *) n=4 ;;
            esac
            ;;
    esac
    printf '%s' "$n"
}

e2e_validate_jobs() {
    local jobs="${1:-${E2E_JOBS:-}}"
    if [ -z "$jobs" ]; then
        jobs="$(e2e_default_jobs)"
    fi
    case "$jobs" in
        ''|*[!0-9]*)
            e2e_error "E2E_JOBS / --jobs must be a positive integer, not '$jobs'"
            return 2
            ;;
    esac
    case "$jobs" in
        *[!0]*) ;;
        *)
            e2e_error "E2E_JOBS / --jobs must be at least 1, not '$jobs'"
            return 2
            ;;
    esac
    E2E_JOBS=$((10#$jobs))
    export E2E_JOBS
}

e2e_terminate_pid_tree() {
    local pid="$1" child
    if command -v pgrep >/dev/null 2>&1; then
        while IFS= read -r child; do
            [ -n "$child" ] || continue
            e2e_terminate_pid_tree "$child"
        done < <(pgrep -P "$pid" 2>/dev/null || true)
    fi
    kill -TERM "$pid" 2>/dev/null || true
}

e2e_cleanup_workers() {
    local pid
    [ "${#E2E_ACTIVE_PIDS[@]}" -gt 0 ] || return 0
    for pid in "${E2E_ACTIVE_PIDS[@]}"; do
        e2e_terminate_pid_tree "$pid"
    done
    sleep 0.1 2>/dev/null || true
    for pid in "${E2E_ACTIVE_PIDS[@]}"; do
        kill -KILL "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    E2E_ACTIVE_PIDS=()
}

e2e_prune_active_pids() {
    local alive=() pid
    for pid in "${E2E_ACTIVE_PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            alive+=("$pid")
        fi
    done
    E2E_ACTIVE_PIDS=("${alive[@]}")
}

e2e_wait_for_worker_slot() {
    local max_jobs="$1"
    while [ "${#E2E_ACTIVE_PIDS[@]}" -ge "$max_jobs" ]; do
        if [ "${BASH_VERSINFO[0]:-0}" -gt 4 ] || { [ "${BASH_VERSINFO[0]:-0}" -eq 4 ] && [ "${BASH_VERSINFO[1]:-0}" -ge 3 ]; }; then
            wait -n 2>/dev/null || true
        else
            wait "${E2E_ACTIVE_PIDS[0]}" 2>/dev/null || true
        fi
        e2e_prune_active_pids
    done
}

e2e_wait_all_workers() {
    local pid
    for pid in "${E2E_ACTIVE_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    E2E_ACTIVE_PIDS=()
}

e2e_validate_supervisor() {
    # Run before any row: a `timeout` that rejects the options or the duration
    # would fail every scenario identically on both sides, and matching
    # failures must not read as matching Git results.
    local timeout_s="${E2E_SCENARIO_TIMEOUT:-120}" code=0
    case "$timeout_s" in
        ''|*[!0-9]*)
            e2e_error "E2E_SCENARIO_TIMEOUT must be a whole number of seconds, not '$timeout_s'"
            return 2
            ;;
    esac
    case "$timeout_s" in
        *[!0]*) ;;
        *)
            e2e_error 'E2E_SCENARIO_TIMEOUT must be at least 1 second'
            return 2
            ;;
    esac
    if ! command -v timeout >/dev/null 2>&1; then
        e2e_log 'warning: timeout not found; scenarios run without a time limit'
        return 0
    fi
    timeout --kill-after=5 "$timeout_s" bash -c 'exit 7' >/dev/null 2>&1 || code=$?
    if [ "$code" != 7 ]; then
        e2e_error "timeout --kill-after=5 $timeout_s does not run a command and return its exit status (probe exited $code, wanted 7)"
        return 2
    fi
}

e2e_launch_failed() {
    case "$1" in
        launch-failed:*) return 0 ;;
    esac
    return 1
}

# Fragments and captured commands read this instead of the matrix loop's input,
# so a command that reads stdin cannot swallow the following table rows.
E2E_NULL_INPUT=/dev/null

e2e_run_eval() {
    # Prints the scenario's exit status, or `launch-failed:<status>` when the
    # supervisor or the child shell failed before the scenario started.
    local repo="$1" script="$2" out="$3" err="$4" remote="${5:-}" row="${6:-}" command_name="${7:-}" side="${8:-}"
    local code timeout_s="${E2E_SCENARIO_TIMEOUT:-120}" started="$3.started"
    rm -f "$started"
    set +e
    if command -v timeout >/dev/null 2>&1; then
        # Scenario fragments are trusted, but a Git command that blocks must be
        # a failed row, not a harness that never finishes. The child sources
        # the library again so the same helper functions are available while
        # `timeout` can still supervise the whole scenario process.
        E2E_GIT_BIN="${E2E_GIT_BIN:-}" E2E_ORD_BIN="${E2E_ORD_BIN:-}" E2E_ORD_FAULT_BIN="${E2E_ORD_FAULT_BIN:-}" timeout --kill-after=5 "$timeout_s" bash -uo pipefail -c '
            source "$7"
            cd "$1" || exit 99
            export EXPERIMENT_REMOTE="$3"
            export EXPERIMENT_ROW="$4"
            export EXPERIMENT_COMMAND="$5"
            export EXPERIMENT_SIDE="$6"
            : > "$8" || exit 99
            # The first failing step ends the fragment with its own status. A
            # step that is meant to fail uses `expect_exit <status> ...`.
            set -eo pipefail
            eval "$2"
        ' experiment-eval "$repo" "$script" "$remote" "$row" "$command_name" "$side" "$E2E_HELPERS_PATH" "$started" <"$E2E_NULL_INPUT" >"$out" 2>"$err"
        code=$?
    else
        (
            cd "$repo" || exit 99
            export EXPERIMENT_REMOTE="$remote"
            export EXPERIMENT_ROW="$row"
            export EXPERIMENT_COMMAND="$command_name"
            export EXPERIMENT_SIDE="$side"
            : > "$started" || exit 99
            set -eo pipefail
            eval "$script"
        ) <"$E2E_NULL_INPUT" >"$out" 2>"$err"
        code=$?
    fi
    set -e
    if [ ! -e "$started" ]; then
        code="launch-failed:$code"
    fi
    rm -f "$started"
    printf '%s\n' "$code"
}

e2e_check_scenario_codes() {
    # Adds row problems for the two sides' e2e_run_eval statuses.
    local code_c="$1" code_p="$2" err_c="$3" err_p="$4"
    if e2e_launch_failed "$code_c" || e2e_launch_failed "$code_p"; then
        local err="$err_c"
        e2e_launch_failed "$code_c" || err="$err_p"
        e2e_problem "the scenario never started (colocated $code_c, plain $code_p): $(e2e_first_line "$err")"
        return 0
    fi
    if [ "$code_c" = 124 ] || [ "$code_p" = 124 ]; then
        e2e_problem "the scenario timed out after ${E2E_SCENARIO_TIMEOUT:-120}s (colocated $code_c, plain $code_p)"
    fi
    [ "$code_c" = "$code_p" ] || e2e_problem "exit status differs (colocated $code_c, plain $code_p)"
}

e2e_run_capture() {
    local repo="$1" out="$2" err="$3"
    shift 3
    local code
    set +e
    (
        cd "$repo" || exit 99
        "$@"
    ) <"$E2E_NULL_INPUT" >"$out" 2>"$err"
    code=$?
    set -e
    printf '%s\n' "$code"
}

# Pure-bash sed BRE pattern escaping for delimiter `|`; sets E2E_SED_ESCAPED
# without spawning a subshell.
e2e_sed_escape_var() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//|/\\|}"
    s="${s//./\\.}"
    s="${s//\*/\\*}"
    s="${s//[/\\[}"
    s="${s//^/\\^}"
    s="${s//$/\\$}"
    E2E_SED_ESCAPED="$s"
}

e2e_sed_replacement_escape() {
    e2e_sed_escape_var "$1"
    printf '%s' "$E2E_SED_ESCAPED"
}

e2e_replace_in_file() {
    local file="$1" needle="$2" replacement="$3" tmp
    [ -n "$needle" ] || return 0
    e2e_sed_escape_var "$needle"
    tmp="$file.normalize"
    sed "s|$E2E_SED_ESCAPED|$replacement|g" "$file" > "$tmp" && mv "$tmp" "$file"
}

e2e_append_sed_replace() {
    local needle="$1" replacement="$2"
    [ -n "$needle" ] || return 0
    e2e_sed_escape_var "$needle"
    E2E_SED_ARGS+=(-e "s|$E2E_SED_ESCAPED|$replacement|g")
}

e2e_normalize_file() {
    local input="$1" output="$2" repo="$3" remote="$4" work="$5"
    [ -e "$input" ] || return 1
    if [ ! -s "$input" ]; then
        : > "$output"
        return 0
    fi

    # Pure-bash fast path on Bash 4+ for non-binary files up to 64 KiB.
    # `read -d '' -n 65537` returns 1 only when EOF is reached before any NUL
    # byte and before 65537 bytes; otherwise (NUL byte or >64 KiB) fall back
    # to sed below.
    if [ "${BASH_VERSINFO[0]:-0}" -ge 4 ] && [ -r "$input" ]; then
        local content="" read_rc=0
        LC_ALL=C IFS= read -r -d '' -n 65537 content < "$input" || read_rc=$?
        if [ "$read_rc" -eq 1 ]; then
            local changed=0 remote_nogit="${remote%.git}"
            # Longer paths first. On Git Bash also normalize the Windows and
            # Windows-forward-slash spellings of the same paths in the same pass.
            if [ -n "$repo" ] && [[ "$content" == *"$repo"* ]]; then
                content="${content//"$repo"/<repo>}"
                changed=1
            fi
            if [ -n "$remote" ] && [[ "$content" == *"$remote"* ]]; then
                content="${content//"$remote"/<remote>}"
                changed=1
            fi
            if [ "$remote_nogit" != "$remote" ] && [ -n "$remote_nogit" ] && [[ "$content" == *"$remote_nogit"* ]]; then
                content="${content//"$remote_nogit"/<remote>}"
                changed=1
            fi
            if [ -n "$work" ] && [[ "$content" == *"$work"* ]]; then
                content="${content//"$work"/<work>}"
                changed=1
            fi
            if command -v cygpath >/dev/null 2>&1; then
                local win_repo win_remote win_work win_repo_fwd win_remote_fwd win_work_fwd
                win_repo="$(cygpath -w "$repo" 2>/dev/null || true)"
                win_remote="$(cygpath -w "$remote" 2>/dev/null || true)"
                win_work="$(cygpath -w "$work" 2>/dev/null || true)"
                win_repo_fwd="${win_repo//\\//}"
                win_remote_fwd="${win_remote//\\//}"
                win_work_fwd="${win_work//\\//}"
                if [ -n "$win_repo" ] && [[ "$content" == *"$win_repo"* ]]; then
                    content="${content//"$win_repo"/<repo>}"
                    changed=1
                fi
                if [ -n "$win_repo_fwd" ] && [[ "$content" == *"$win_repo_fwd"* ]]; then
                    content="${content//"$win_repo_fwd"/<repo>}"
                    changed=1
                fi
                if [ -n "$win_remote" ] && [[ "$content" == *"$win_remote"* ]]; then
                    content="${content//"$win_remote"/<remote>}"
                    changed=1
                fi
                if [ -n "$win_remote_fwd" ] && [[ "$content" == *"$win_remote_fwd"* ]]; then
                    content="${content//"$win_remote_fwd"/<remote>}"
                    changed=1
                fi
                if [ -n "$win_work" ] && [[ "$content" == *"$win_work"* ]]; then
                    content="${content//"$win_work"/<work>}"
                    changed=1
                fi
                if [ -n "$win_work_fwd" ] && [[ "$content" == *"$win_work_fwd"* ]]; then
                    content="${content//"$win_work_fwd"/<work>}"
                    changed=1
                fi
            fi
            if [ "$input" != "$output" ] || [ "$changed" -ne 0 ]; then
                printf '%s' "$content" > "$output"
            fi
            return 0
        fi
    fi

    E2E_SED_ARGS=()
    # Longer paths first. On Git Bash also normalize the Windows and
    # Windows-forward-slash spellings of the same paths in the same pass.
    e2e_append_sed_replace "$repo" '<repo>'
    e2e_append_sed_replace "$remote" '<remote>'
    # Git names a local remote without its .git suffix in fetch output.
    if [ "${remote%.git}" != "$remote" ]; then
        e2e_append_sed_replace "${remote%.git}" '<remote>'
    fi
    e2e_append_sed_replace "$work" '<work>'
    if command -v cygpath >/dev/null 2>&1; then
        local win_repo win_remote win_work
        win_repo="$(cygpath -w "$repo" 2>/dev/null || true)"
        win_remote="$(cygpath -w "$remote" 2>/dev/null || true)"
        win_work="$(cygpath -w "$work" 2>/dev/null || true)"
        e2e_append_sed_replace "$win_repo" '<repo>'
        e2e_append_sed_replace "${win_repo//\\//}" '<repo>'
        e2e_append_sed_replace "$win_remote" '<remote>'
        e2e_append_sed_replace "${win_remote//\\//}" '<remote>'
        e2e_append_sed_replace "$win_work" '<work>'
        e2e_append_sed_replace "${win_work//\\//}" '<work>'
    fi
    if [ "${#E2E_SED_ARGS[@]}" -eq 0 ]; then
        [ "$input" = "$output" ] || cp "$input" "$output"
    elif [ "$input" = "$output" ]; then
        local tmp="$output.normalize"
        sed "${E2E_SED_ARGS[@]}" "$input" > "$tmp" && mv "$tmp" "$output"
    else
        sed "${E2E_SED_ARGS[@]}" "$input" > "$output"
    fi
}

# Probe once per shell whether `find` supports GNU `-printf`.
e2e_probe_find_printf() {
    if [ -z "${E2E_FIND_HAS_PRINTF:-}" ]; then
        local out
        if out="$(find . -maxdepth 0 -printf '%y' 2>/dev/null)" && [ "${out%$'\r'}" = "d" ]; then
            E2E_FIND_HAS_PRINTF=1
        else
            E2E_FIND_HAS_PRINTF=0
        fi
    fi
}

# Probe once per shell whether `git for-each-ref` supports `--exclude` (Git >= 2.45).
e2e_probe_git_for_each_ref_exclude() {
    local repo="${1:-.}"
    if [ -z "${E2E_GIT_FOR_EACH_REF_EXCLUDE:-}" ]; then
        if git -C "$repo" for-each-ref --exclude='refs/ord/*' --count=0 >/dev/null 2>&1; then
            E2E_GIT_FOR_EACH_REF_EXCLUDE=1
        else
            E2E_GIT_FOR_EACH_REF_EXCLUDE=0
        fi
    fi
}

e2e_file_manifest_cwd() {
    local all_paths=() all_rels=() all_kinds=() all_targets=() reg_paths=() modes=() hashes=()
    local path local_rel

    if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
        local rec rest ftype fmode ftarget
        while IFS= read -r -d '' rec; do
            rec="${rec%$'\r'}"
            path="${rec%%$'\t'*}"
            local_rel="${path#./}"
            [ "$local_rel" = "." ] && continue
            rest="${rec#*$'\t'}"
            ftype="${rest%%$'\t'*}"
            rest="${rest#*$'\t'}"
            fmode="${rest%%$'\t'*}"
            ftarget="${rest#*$'\t'}"
            all_rels+=("$local_rel")
            case "$ftype" in
                l)
                    all_kinds+=("L")
                    all_targets+=("${ftarget%$'\r'}")
                    ;;
                f)
                    all_kinds+=("F")
                    all_targets+=("")
                    reg_paths+=("$path")
                    modes+=("${fmode%$'\r'}")
                    ;;
                d)
                    all_kinds+=("D")
                    all_targets+=("")
                    ;;
                *)
                    all_kinds+=("O")
                    all_targets+=("")
                    ;;
            esac
        done < <(find . \( -name .git -o -name .ord \) -prune -o -printf '%p\t%y\t%m\t%l\0' 2>/dev/null | LC_ALL=C sort -z)
    else
        while IFS= read -r -d '' path; do
            local_rel="${path#./}"
            [ "$local_rel" = "." ] && continue
            all_paths+=("$path")
            all_rels+=("$local_rel")
            if [ -L "$path" ]; then
                all_kinds+=("L")
            elif [ -f "$path" ]; then
                all_kinds+=("F")
                reg_paths+=("$path")
            elif [ -d "$path" ]; then
                all_kinds+=("D")
            else
                all_kinds+=("O")
            fi
        done < <(find . \( -name .git -o -name .ord \) -prune -o -print0 2>/dev/null | LC_ALL=C sort -z)
    fi

    local reg_count="${#reg_paths[@]}"
    if [ "$reg_count" -gt 0 ]; then
        local chunk_size=500 offset=0 chunk_end chunk_len line
        local chunk=() chunk_modes=() chunk_hashes=()
        while [ "$offset" -lt "$reg_count" ]; do
            chunk_end=$((offset + chunk_size))
            if [ "$chunk_end" -gt "$reg_count" ]; then
                chunk_end="$reg_count"
            fi
            chunk_len=$((chunk_end - offset))
            chunk=("${reg_paths[@]:offset:chunk_len}")

            if [ "${E2E_FIND_HAS_PRINTF:-0}" != "1" ]; then
                chunk_modes=()
                while IFS= read -r line; do
                    chunk_modes+=("${line%$'\r'}")
                done < <(stat -c '%a' -- "${chunk[@]}" 2>/dev/null)
                if [ "${#chunk_modes[@]}" -ne "$chunk_len" ]; then
                    chunk_modes=()
                    local p m
                    for p in "${chunk[@]}"; do
                        m="$(stat -c '%a' -- "$p" 2>/dev/null || printf '?')" || return 1
                        chunk_modes+=("${m%$'\r'}")
                    done
                fi
                modes+=("${chunk_modes[@]}")
            fi

            chunk_hashes=()
            while IFS= read -r line; do
                chunk_hashes+=("${line%% *}")
            done < <(sha256sum -- "${chunk[@]}" 2>/dev/null)
            if [ "${#chunk_hashes[@]}" -ne "$chunk_len" ]; then
                chunk_hashes=()
                local p h
                for p in "${chunk[@]}"; do
                    h="$(sha256sum -- "$p" 2>/dev/null | awk 'NR == 1 { print $1 }')" || return 1
                    chunk_hashes+=("$h")
                done
            fi
            hashes+=("${chunk_hashes[@]}")

            offset="$chunk_end"
        done
    fi

    local i reg_i=0 kind target
    for ((i = 0; i < ${#all_rels[@]}; i++)); do
        kind="${all_kinds[i]}"
        case "$kind" in
            L)
                if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
                    target="${all_targets[i]}"
                else
                    target="$(readlink "${all_paths[i]}")" || return 1
                fi
                printf 'L %s -> %s\n' "${all_rels[i]}" "$target"
                ;;
            F)
                printf 'F %s %s %s\n' "${modes[reg_i]}" "${hashes[reg_i]}" "${all_rels[i]}"
                reg_i=$((reg_i + 1))
                ;;
            D)
                printf 'D %s\n' "${all_rels[i]}"
                ;;
            *)
                printf 'O %s\n' "${all_rels[i]}"
                ;;
        esac
    done
}

e2e_file_manifest() {
    local root="$1"
    e2e_probe_find_printf
    if [ "$root" = "." ]; then
        e2e_file_manifest_cwd
    else
        (
            cd "$root" || exit 1
            e2e_file_manifest_cwd
        )
    fi
}

e2e_capture_state() {
    local repo="$1" out="$2"
    e2e_probe_git_for_each_ref_exclude "$repo"
    e2e_probe_find_printf
    {
        [ -d "$repo" ] || return 1

        local refs_out="" refs_ok=0
        if [ "${E2E_GIT_FOR_EACH_REF_EXCLUDE:-0}" = "1" ]; then
            if refs_out="$(git -C "$repo" for-each-ref --exclude='refs/ord/*' --format='%(refname) %(objectname) %(objecttype)' 2>/dev/null)"; then
                refs_ok=1
            else
                refs_out=""
            fi
        else
            local raw_refs="" rline
            if raw_refs="$(git -C "$repo" for-each-ref --format='%(refname) %(objectname) %(objecttype)' 2>/dev/null)"; then
                refs_ok=1
                if [ -n "$raw_refs" ]; then
                    while IFS= read -r rline; do
                        case "$rline" in
                            refs/ord/*) continue ;;
                        esac
                        refs_out+="$rline"$'\n'
                    done <<< "$raw_refs"
                    refs_out="${refs_out%$'\n'}"
                fi
            fi
        fi

        local head_oid="" head_ref="" head_resolved=0
        if [ "$refs_ok" -eq 1 ] && [ -f "$repo/.git/HEAD" ]; then
            local head_file=""
            if IFS= read -r head_file < "$repo/.git/HEAD" 2>/dev/null; then
                head_file="${head_file%$'\r'}"
                case "$head_file" in
                    'ref: refs/ord/'*)
                        # Excluded from refs_out; resolve via git rev-parse below.
                        ;;
                    'ref: refs/'*)
                        head_ref="${head_file#ref: }"
                        local refs_padded=$'\n'"$refs_out"$'\n'
                        if [[ "$refs_padded" == *$'\n'"$head_ref "* ]]; then
                            local rest="${refs_padded#*$'\n'"$head_ref "}"
                            rest="${rest%%$'\n'*}"
                            head_oid="${rest%% *}"
                            head_oid="${head_oid%$'\r'}"
                        else
                            head_oid='<no-head>'
                        fi
                        head_resolved=1
                        ;;
                    *)
                        if [[ "$head_file" =~ ^[0-9a-f]{40}$ ]] || [[ "$head_file" =~ ^[0-9a-f]{64}$ ]]; then
                            head_ref='<detached-or-unborn>'
                            head_oid="$head_file"
                            head_resolved=1
                        fi
                        ;;
                esac
            fi
        fi

        if [ "$head_resolved" -eq 0 ]; then
            local head_out
            if head_out="$(git -C "$repo" rev-parse HEAD --symbolic-full-name HEAD 2>/dev/null)" && [ "$head_out" != "${head_out#*$'\n'}" ]; then
                head_oid="${head_out%%$'\n'*}"
                head_ref="${head_out#*$'\n'}"
                head_oid="${head_oid%$'\r'}"
                head_ref="${head_ref%$'\r'}"
                if [ -z "$head_ref" ] || [ "$head_ref" = "HEAD" ]; then
                    head_ref='<detached-or-unborn>'
                fi
            else
                head_ref="$(git -C "$repo" symbolic-ref -q HEAD 2>/dev/null)" || head_ref='<detached-or-unborn>'
                head_ref="${head_ref%$'\r'}"
                head_oid='<no-head>'
            fi
        fi

        printf '[head]\n%s\n%s\n' "$head_ref" "$head_oid"

        printf '[refs]\n'
        if [ -n "$refs_out" ]; then
            printf '%s\n' "$refs_out"
        fi

        local ls_out index_stage="" index_tags="" ls_line
        ls_out="$(git -C "$repo" ls-files --stage -t)" || return 1
        if [ -n "$ls_out" ]; then
            while IFS= read -r ls_line; do
                ls_line="${ls_line%$'\r'}"
                index_stage+="${ls_line#* }"$'\n'
                index_tags+="${ls_line%% *} ${ls_line#*$'\t'}"$'\n'
            done <<< "$ls_out"
        fi
        printf '[index]\n%s[index-tags]\n%s' "$index_stage" "$index_tags"

        printf '[files]\n'
        e2e_file_manifest "$repo" || return 1
    } >"$out" 2>"$out.err"
}

e2e_capture_config_hooks() {
    local repo="$1" out="$2"
    {
        [ -d "$repo" ] || return 1
        printf '[config]\n'
        if [ -f "$repo/.git/config" ]; then
            local cfg="" cfg_rc=0
            if [ -r "$repo/.git/config" ]; then
                LC_ALL=C IFS= read -r -d '' cfg < "$repo/.git/config" || cfg_rc=$?
                if [ "$cfg_rc" -eq 0 ] && [ -s "$repo/.git/config" ]; then
                    cat "$repo/.git/config" || return 1
                else
                    printf '%s' "$cfg"
                fi
            else
                cat "$repo/.git/config" || return 1
            fi
        else
            printf '<missing>\n'
        fi
        printf '[hooks]\n'
        if [ -d "$repo/.git/hooks" ]; then
            local had_nullglob=0 had_dotglob=0
            shopt -q nullglob && had_nullglob=1
            shopt -q dotglob && had_dotglob=1
            shopt -s nullglob dotglob
            local hook_entries=("$repo/.git/hooks"/*)
            [ "$had_nullglob" -eq 1 ] || shopt -u nullglob
            [ "$had_dotglob" -eq 1 ] || shopt -u dotglob

            if [ "${#hook_entries[@]}" -gt 0 ]; then
                (
                    cd "$repo" || exit 1
                    local hooks=() hook
                    while IFS= read -r -d '' hook; do
                        hooks+=("$hook")
                    done < <(find .git/hooks -type f -print0 2>/dev/null | LC_ALL=C sort -z)

                    local hook_count="${#hooks[@]}"
                    if [ "$hook_count" -gt 0 ]; then
                        local chunk_size=500 offset=0 chunk_end chunk_len line i
                        local chunk=() chunk_modes=() chunk_hashes=()
                        while [ "$offset" -lt "$hook_count" ]; do
                            chunk_end=$((offset + chunk_size))
                            if [ "$chunk_end" -gt "$hook_count" ]; then
                                chunk_end="$hook_count"
                            fi
                            chunk_len=$((chunk_end - offset))
                            chunk=("${hooks[@]:offset:chunk_len}")

                            chunk_modes=()
                            while IFS= read -r line; do
                                chunk_modes+=("${line%$'\r'}")
                            done < <(stat -c '%a' -- "${chunk[@]}" 2>/dev/null)
                            if [ "${#chunk_modes[@]}" -ne "$chunk_len" ]; then
                                chunk_modes=()
                                local p m
                                for p in "${chunk[@]}"; do
                                    m="$(stat -c '%a' -- "$p" 2>/dev/null || printf '?')" || exit 1
                                    chunk_modes+=("${m%$'\r'}")
                                done
                            fi

                            chunk_hashes=()
                            while IFS= read -r line; do
                                chunk_hashes+=("${line%% *}")
                            done < <(sha256sum -- "${chunk[@]}" 2>/dev/null)
                            if [ "${#chunk_hashes[@]}" -ne "$chunk_len" ]; then
                                chunk_hashes=()
                                local p h
                                for p in "${chunk[@]}"; do
                                    h="$(sha256sum -- "$p" 2>/dev/null | awk 'NR == 1 { print $1 }')" || exit 1
                                    chunk_hashes+=("$h")
                                done
                            fi

                            for ((i = 0; i < chunk_len; i++)); do
                                printf '%s %s %s\n' "${chunk_modes[i]}" "${chunk_hashes[i]}" "${chunk[i]}"
                            done

                            offset="$chunk_end"
                        done
                    fi
                ) || return 1
            fi
        else
            printf '<no hooks directory>\n'
        fi
    } >"$out" 2>"$out.err"
}

e2e_problem() {
    E2E_ROW_PROBLEMS+=("$1")
}

e2e_note() {
    E2E_ROW_NOTES+=("$1")
}

e2e_first_line() {
    sed -n '1p' "$1" 2>/dev/null
}

e2e_compare_files() {
    local label="$1" left="$2" right="$3"
    if ! cmp -s "$left" "$right"; then
        e2e_problem "$label differ"
    fi
}

e2e_capture_objects_fingerprint() {
    local repo="$1" out="$2" extra_list
    e2e_probe_find_printf
    case "$out" in
        /*|[A-Za-z]:/*|[A-Za-z]:\\*) extra_list="$out.extra" ;;
        *) extra_list="$PWD/$out.extra" ;;
    esac
    (
        set -o pipefail
        [ -d "$repo/.git/objects" ] || exit 1
        cd "$repo/.git/objects" || exit 1
        hash_paths() {
            local chunk_size=500 offset=0 chunk_end chunk_len
            local paths=("$@") chunk=()
            while [ "$offset" -lt "${#paths[@]}" ]; do
                chunk_end=$((offset + chunk_size))
                [ "$chunk_end" -le "${#paths[@]}" ] || chunk_end="${#paths[@]}"
                chunk_len=$((chunk_end - offset))
                chunk=("${paths[@]:offset:chunk_len}")
                sha256sum -- "${chunk[@]}" || return 1
                offset="$chunk_end"
            done
        }
        if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
            find . -mindepth 1 -regextype posix-extended \
                -printf '%P\t%y\t%s\t%T@\t%l\n' \
                -type f ! -regex '^\./[0-9a-f]{2}/[0-9a-f]{38}([0-9a-f]{24})?$' \
                -fprintf "$extra_list" '%p\0' 2>/dev/null \
                | LC_ALL=C sort || exit 1
            if [ -s "$extra_list" ]; then
                LC_ALL=C sort -z "$extra_list" | {
                    local path extra_paths=()
                    while IFS= read -r -d '' path; do
                        extra_paths+=("$path")
                    done
                    if [ "${#extra_paths[@]}" -gt 0 ]; then
                        hash_paths "${extra_paths[@]}" || exit 1
                    fi
                } || exit 1
            fi
        else
            find . -mindepth 1 -print0 2>/dev/null \
                | LC_ALL=C sort -z \
                | {
                    local path reg_paths=()
                    while IFS= read -r -d '' path; do
                        if [ -L "$path" ]; then
                            printf 'L %s -> %s\n' "${path#./}" "$(readlink -- "$path")" || exit 1
                        elif [ -f "$path" ]; then
                            reg_paths+=("$path")
                        elif [ -d "$path" ]; then
                            printf 'D %s\n' "${path#./}"
                        else
                            printf 'O %s\n' "${path#./}"
                        fi
                    done
                    if [ "${#reg_paths[@]}" -gt 0 ]; then
                        hash_paths "${reg_paths[@]}" || exit 1
                    fi
                }
        fi
    ) >"$out" 2>"$out.err"
}

e2e_capture_base_fingerprints() {
    unset E2E_BASE_COLOCATED_STATE E2E_BASE_PLAIN_STATE E2E_BASE_COLOCATED_OBJECTS E2E_BASE_PLAIN_OBJECTS
    local c_state="$E2E_WORK/base-colocated.state"
    local p_state="$E2E_WORK/base-plain.state"
    local c_objs="$E2E_WORK/base-colocated.objects"
    local p_objs="$E2E_WORK/base-plain.objects"
    e2e_capture_state "$E2E_BASE_COLOCATED" "$c_state" || return 1
    e2e_capture_state "$E2E_BASE_PLAIN" "$p_state" || return 1
    e2e_capture_objects_fingerprint "$E2E_BASE_COLOCATED" "$c_objs" || return 1
    e2e_capture_objects_fingerprint "$E2E_BASE_PLAIN" "$p_objs" || return 1
    E2E_BASE_COLOCATED_STATE="$c_state"
    E2E_BASE_PLAIN_STATE="$p_state"
    E2E_BASE_COLOCATED_OBJECTS="$c_objs"
    E2E_BASE_PLAIN_OBJECTS="$p_objs"
    export E2E_BASE_COLOCATED_STATE E2E_BASE_PLAIN_STATE E2E_BASE_COLOCATED_OBJECTS E2E_BASE_PLAIN_OBJECTS
}

e2e_can_skip_fsck() {
    local row="$1" colocated="$2" plain="$3" category="$4" setup="$5"
    case "$category" in
        inspect|helper|service) ;;
        *) return 1 ;;
    esac
    [ "$setup" = "-" ] || return 1
    [ -n "${E2E_BASE_COLOCATED_STATE:-}" ] && [ -s "$E2E_BASE_COLOCATED_STATE" ] || return 1
    [ -n "${E2E_BASE_PLAIN_STATE:-}" ] && [ -s "$E2E_BASE_PLAIN_STATE" ] || return 1
    [ -n "${E2E_BASE_COLOCATED_OBJECTS:-}" ] && [ -s "$E2E_BASE_COLOCATED_OBJECTS" ] || return 1
    [ -n "${E2E_BASE_PLAIN_OBJECTS:-}" ] && [ -s "$E2E_BASE_PLAIN_OBJECTS" ] || return 1
    [ -f "$row/state-colocated" ] && cmp -s "$row/state-colocated" "$E2E_BASE_COLOCATED_STATE" || return 1
    [ -f "$row/state-plain" ] && cmp -s "$row/state-plain" "$E2E_BASE_PLAIN_STATE" || return 1
    e2e_capture_objects_fingerprint "$colocated" "$row/objects-colocated" || return 1
    cmp -s "$row/objects-colocated" "$E2E_BASE_COLOCATED_OBJECTS" || return 1
    e2e_capture_objects_fingerprint "$plain" "$row/objects-plain" || return 1
    cmp -s "$row/objects-plain" "$E2E_BASE_PLAIN_OBJECTS" || return 1
    return 0
}

e2e_run_postchecks() {
    local row="$1" colocated="$2" plain="$3" category="$4" guide="$5" setup="${6:-}"
    local code detail
    if ! e2e_can_skip_fsck "$row" "$colocated" "$plain" "$category" "$setup"; then
        code="$(e2e_run_capture "$colocated" "$row/fsck-colocated.out" "$row/fsck-colocated.err" git fsck --strict)"
        [ "$code" = 0 ] || e2e_problem "git fsck --strict failed in the colocated repository: $(e2e_first_line "$row/fsck-colocated.err")"
        code="$(e2e_run_capture "$plain" "$row/fsck-plain.out" "$row/fsck-plain.err" git fsck --strict)"
        [ "$code" = 0 ] || e2e_problem "git fsck --strict failed in the plain repository: $(e2e_first_line "$row/fsck-plain.err")"
    fi

    case "$category" in
        inspect|helper|service) return 0 ;;
    esac

    if [ ! -d "$colocated/.ord" ]; then
        if [ "$guide" = "-" ]; then
            e2e_problem "the colocated scenario removed .ord unexpectedly"
        else
            e2e_note ".ord was removed by the documented scenario, so ord post-checks do not apply"
        fi
        return 0
    fi

    code="$(e2e_run_capture "$colocated" "$row/ord-sync.out" "$row/ord-sync.err" "$E2E_ORD_BIN" git sync)"
    if [ "$code" != 0 ]; then
        detail="$(e2e_first_line "$row/ord-sync.err")"
        e2e_problem "ord git sync failed after the scenario (import may be unavailable until task 6.1 lands): $detail"
    fi
    code="$(e2e_run_capture "$colocated" "$row/ord-status.out" "$row/ord-status.err" "$E2E_ORD_BIN" status)"
    [ "$code" = 0 ] || e2e_problem "ord status failed after the scenario: $(e2e_first_line "$row/ord-status.err")"
    code="$(e2e_run_capture "$colocated" "$row/ord-verify.out" "$row/ord-verify.err" "$E2E_ORD_BIN" verify)"
    [ "$code" = 0 ] || e2e_problem "ord verify failed after the scenario: $(e2e_first_line "$row/ord-verify.err")"
}

e2e_join_problems() {
    local out="" p count=0
    for p in "${E2E_ROW_PROBLEMS[@]}"; do
        count=$((count + 1))
        [ "$count" -gt 2 ] && break
        if [ -z "$out" ]; then
            out="$p"
        else
            out="$out; $p"
        fi
    done
    if [ "${#E2E_ROW_PROBLEMS[@]}" -gt 2 ]; then
        out="$out; and $((${#E2E_ROW_PROBLEMS[@]} - 2)) more"
    fi
    printf '%s' "$out"
}

e2e_join_notes() {
    local out="" p
    for p in "${E2E_ROW_NOTES[@]}"; do
        if [ -z "$out" ]; then
            out="$p"
        else
            out="$out; $p"
        fi
    done
    printf '%s' "$out"
}

e2e_run_command_row() {
    local line="$1" index="$2"
    local cmd category setup scenario expected guide row colocated plain remote_colocated remote_plain needs_remote=0
    IFS=$'\t' read -r cmd category setup scenario expected guide <<< "$line"
    row="$E2E_WORK/rows/commands/$(printf '%03d' "$index")-$cmd"
    colocated="$row/colocated"
    plain="$row/plain"
    remote_colocated="$row/remote-colocated.git"
    remote_plain="$row/remote-plain.git"
    E2E_ROW_PROBLEMS=()
    E2E_ROW_NOTES=()

    if e2e_needs_remote "$cmd" "$setup" "$scenario"; then
        needs_remote=1
    fi

    mkdir -p "$row" || e2e_problem "could not create row directory $row"
    if ! e2e_prepare_pair "$row" "$setup" "$needs_remote" >"$row/prepare.log" 2>&1; then
        e2e_problem "fixture setup failed: $(e2e_first_line "$row/setup.err")"
    else
        local code_c code_p
        code_c="$(e2e_run_eval "$colocated" "$scenario" "$row/colocated.out" "$row/colocated.err" "$remote_colocated" "$row" "$cmd" colocated)"
        code_p="$(e2e_run_eval "$plain" "$scenario" "$row/plain.out" "$row/plain.err" "$remote_plain" "$row" "$cmd" plain)"
        printf '%s\n' "$code_c" > "$row/colocated.code"
        printf '%s\n' "$code_p" > "$row/plain.code"
        e2e_normalize_file "$row/colocated.out" "$row/colocated.out.norm" "$colocated" "$remote_colocated" "$E2E_WORK"
        e2e_normalize_file "$row/plain.out" "$row/plain.out.norm" "$plain" "$remote_plain" "$E2E_WORK"
        e2e_normalize_file "$row/colocated.err" "$row/colocated.err.norm" "$colocated" "$remote_colocated" "$E2E_WORK"
        e2e_normalize_file "$row/plain.err" "$row/plain.err.norm" "$plain" "$remote_plain" "$E2E_WORK"

        e2e_check_scenario_codes "$code_c" "$code_p" "$row/colocated.err" "$row/plain.err"
        if ! e2e_launch_failed "$code_c" && ! e2e_launch_failed "$code_p"; then
            [ "$code_p" = "$expected" ] || e2e_problem "plain Git exited $code_p, expected $expected: $(e2e_first_line "$row/plain.err")"
            [ "$code_c" = "$expected" ] || e2e_problem "colocated Git exited $code_c, expected $expected: $(e2e_first_line "$row/colocated.err")"
        fi
        e2e_compare_files stdout "$row/colocated.out.norm" "$row/plain.out.norm"
        e2e_compare_files stderr "$row/colocated.err.norm" "$row/plain.err.norm"

        if e2e_capture_state "$colocated" "$row/state-colocated" && e2e_capture_state "$plain" "$row/state-plain"; then
            e2e_compare_files 'refs, index or working files' "$row/state-colocated" "$row/state-plain"
        else
            e2e_problem "could not capture post-scenario refs, index and files"
        fi

        e2e_run_postchecks "$row" "$colocated" "$plain" "$category" "$guide" "$setup"

        if e2e_capture_config_hooks "$colocated" "$row/config-hooks-colocated" && e2e_capture_config_hooks "$plain" "$row/config-hooks-plain"; then
            e2e_normalize_file "$row/config-hooks-colocated" "$row/config-hooks-colocated.norm" "$colocated" "$remote_colocated" "$E2E_WORK"
            e2e_normalize_file "$row/config-hooks-plain" "$row/config-hooks-plain.norm" "$plain" "$remote_plain" "$E2E_WORK"
            e2e_compare_files '.git/config or .git/hooks' "$row/config-hooks-colocated.norm" "$row/config-hooks-plain.norm"
        else
            e2e_problem "could not capture .git/config and .git/hooks after the scenario"
        fi
    fi

    local result evidence notes row_status record
    if [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ]; then
        notes="$(e2e_join_notes)"
        if [ "$guide" != "-" ]; then
            result="documented difference (docs/m3/README.md$guide)"
            evidence="exit status $expected as expected; comparison passed; documented behavior${notes:+; $notes}"
        else
            result='same as plain Git'
            evidence="exit status $expected as expected; output, refs, index and files matched${notes:+; $notes}"
        fi
        row_status=ok
        E2E_COMMAND_SAME_OR_DOCUMENTED=$((E2E_COMMAND_SAME_OR_DOCUMENTED + 1))
    else
        result='failure'
        evidence="$(e2e_join_problems)"
        row_status=fail
        E2E_COMMAND_FAILURES=$((E2E_COMMAND_FAILURES + 1))
    fi
    record="$cmd|$category|$result|$evidence"
    printf '%s\n' "$record" > "$row/result.line"
    printf '%s\n' "$row_status" > "$row/result.status"
    E2E_COMMAND_RESULTS+=("$record")
}

e2e_run_command_matrix() {
    local commands_file line cmd category index=0 jobs="${E2E_JOBS:-1}"
    local planned_lines=() planned_cmds=() planned_cats=() planned_rows=()
    commands_file="$(e2e_commands_file)"
    while IFS= read -r line; do
        case "$line" in
            command$'\t'category$'\t'setup$'\t'scenario$'\t'expected$'\t'guide) continue ;;
        esac
        cmd="${line%%$'\t'*}"
        e2e_command_available "$cmd" || continue
        index=$((index + 1))
        local rest="${line#*$'\t'}"
        category="${rest%%$'\t'*}"
        planned_lines+=("$line")
        planned_cmds+=("$cmd")
        planned_cats+=("$category")
        planned_rows+=("$E2E_WORK/rows/commands/$(printf '%03d' "$index")-$cmd")
    done < "$commands_file"

    e2e_probe_find_printf
    if [ -n "${E2E_GIT_BIN:-}" ] && [ -e "${E2E_ROOT:-}/.git" ]; then
        e2e_probe_git_for_each_ref_exclude "$E2E_ROOT"
    fi

    local i row_index
    if [ "$jobs" -le 1 ]; then
        for ((i = 0; i < ${#planned_lines[@]}; i++)); do
            row_index=$((i + 1))
            e2e_log "command row $row_index: ${planned_cmds[i]}"
            e2e_run_command_row "${planned_lines[i]}" "$row_index"
        done
        return 0
    fi

    for ((i = 0; i < ${#planned_lines[@]}; i++)); do
        row_index=$((i + 1))
        e2e_wait_for_worker_slot "$jobs"
        e2e_log "command row $row_index: ${planned_cmds[i]}"
        (
            trap - EXIT INT TERM
            E2E_ACTIVE_PIDS=()
            e2e_run_command_row "${planned_lines[i]}" "$row_index"
        ) &
        E2E_ACTIVE_PIDS+=("$!")
    done
    e2e_wait_all_workers

    local row result_line row_status
    for ((i = 0; i < ${#planned_rows[@]}; i++)); do
        row="${planned_rows[i]}"
        if [ -f "$row/result.line" ] && [ -f "$row/result.status" ]; then
            IFS= read -r result_line < "$row/result.line"
            IFS= read -r row_status < "$row/result.status"
            E2E_COMMAND_RESULTS+=("$result_line")
            if [ "$row_status" = ok ]; then
                E2E_COMMAND_SAME_OR_DOCUMENTED=$((E2E_COMMAND_SAME_OR_DOCUMENTED + 1))
            else
                E2E_COMMAND_FAILURES=$((E2E_COMMAND_FAILURES + 1))
            fi
        else
            E2E_COMMAND_RESULTS+=("${planned_cmds[i]}|${planned_cats[i]}|failure|worker exited abnormally before writing row result")
            E2E_COMMAND_FAILURES=$((E2E_COMMAND_FAILURES + 1))
        fi
    done
}

# The commits either side has: Git's refs, HEAD and reflogs, and every commit
# the Repository exported or imported. The bridge writes refs without reflog
# entries, so an ord-side commit that a later undo moved off every ref is only
# found through the mapping.
e2e_collect_commit_ledger() {
    local repo="$1" out="$2"
    (
        cd "$repo" || exit 1
        {
            "$E2E_ORD_BIN" git mapping 2>/dev/null <"$E2E_NULL_INPUT" | awk '{ print $1 }' || true
            git rev-list --all 2>/dev/null || true
            git rev-list HEAD 2>/dev/null || true
            git reflog --all --format=%H 2>/dev/null || true
            git reflog --format=%H 2>/dev/null || true
            git for-each-ref --format='%(objectname)' 2>/dev/null || true
        } | sed '/^[[:space:]]*$/d' | LC_ALL=C sort -u
    ) > "$out"
}

e2e_reachable_commits() {
    local repo="$1" out="$2"
    (
        cd "$repo" || exit 1
        {
            git rev-list --all 2>/dev/null || true
            git rev-list HEAD 2>/dev/null || true
        } | sed '/^[[:space:]]*$/d' | LC_ALL=C sort -u
    ) > "$out"
}

# The newest ordinary undo Operation in an `ord log --ops` listing. `undo run`
# is a different Operation type and must not be selected.
e2e_undo_operation_prefix() {
    awk '$3 == "undo" && $4 != "run" { print $1; exit }' "$1"
}

# Verifies retained undo commits by recovery, not by object-database presence:
# copy the whole repository, remove unreachable candidate commit objects from
# the copy, undo the undo there, and require the copy to pass ord verify and
# git fsck before accepting any re-exported commit IDs. The original row is
# left exactly as its scenario and sync ended.
e2e_verify_undo_recovery() {
    local repo="$1" row="$2" candidates="$3" recovered="$4"
    local copy="$row/recovery-copy" ops="$row/recovery-ord-ops" absent="$row/recovery-absent-before"
    local undo_op code count=0 commit type_code
    : > "$recovered"
    : > "$absent"
    [ -s "$candidates" ] || return 0
    if [ -e "$copy" ]; then
        e2e_problem "scratch recovery copy already exists: $copy"
        return 1
    fi
    if ! cp -a "$repo" "$copy"; then
        e2e_problem "could not copy the repository for scratch undo recovery"
        return 1
    fi

    # Reflog entries may keep the original Git object alive. Remove that copy
    # first; otherwise cat-file afterwards would prove only object existence,
    # which is exactly what this check is not allowed to accept.
    code="$(e2e_run_capture "$copy" "$row/recovery-reflog-expire.out" "$row/recovery-reflog-expire.err" git reflog expire --expire=now --all)"
    if [ "$code" != 0 ]; then
        e2e_problem "could not expire reflogs in the scratch recovery copy: $(e2e_first_line "$row/recovery-reflog-expire.err")"
        return 1
    fi
    code="$(e2e_run_capture "$copy" "$row/recovery-gc.out" "$row/recovery-gc.err" git gc --prune=now)"
    if [ "$code" != 0 ]; then
        e2e_problem "could not prune the scratch recovery copy: $(e2e_first_line "$row/recovery-gc.err")"
        return 1
    fi
    while IFS= read -r commit; do
        [ -n "$commit" ] || continue
        type_code="$(e2e_run_capture "$copy" "$row/recovery-pre-cat-file.out" "$row/recovery-pre-cat-file.err" git cat-file -e "$commit")"
        if [ "$type_code" = 0 ]; then
            e2e_problem "scratch recovery could not remove the pre-existing Git object for $commit, so re-export cannot be proven"
            return 1
        fi
        printf '%s\n' "$commit" >> "$absent"
    done < "$candidates"

    code="$(e2e_run_capture "$copy" "$ops" "$row/recovery-ord-ops.err" "$E2E_ORD_BIN" log --ops)"
    if [ "$code" != 0 ]; then
        e2e_problem "could not list operations in the scratch recovery copy: $(e2e_first_line "$row/recovery-ord-ops.err")"
        return 1
    fi
    undo_op="$(e2e_undo_operation_prefix "$ops")"
    if [ -z "$undo_op" ]; then
        e2e_problem "scratch recovery found no ordinary undo operation to undo"
        return 1
    fi
    code="$(e2e_run_capture "$copy" "$row/recovery-undo.out" "$row/recovery-undo.err" "$E2E_ORD_BIN" undo --op "$undo_op")"
    if [ "$code" != 0 ]; then
        e2e_problem "scratch recovery with ord undo --op $undo_op failed: $(e2e_first_line "$row/recovery-undo.err")"
        return 1
    fi
    code="$(e2e_run_capture "$copy" "$row/recovery-verify.out" "$row/recovery-verify.err" "$E2E_ORD_BIN" verify)"
    if [ "$code" != 0 ]; then
        e2e_problem "ord verify failed in the scratch recovery copy: $(e2e_first_line "$row/recovery-verify.err")"
        return 1
    fi
    code="$(e2e_run_capture "$copy" "$row/recovery-fsck.out" "$row/recovery-fsck.err" git fsck --strict)"
    if [ "$code" != 0 ]; then
        e2e_problem "git fsck --strict failed in the scratch recovery copy: $(e2e_first_line "$row/recovery-fsck.err")"
        return 1
    fi
    while IFS= read -r commit; do
        [ -n "$commit" ] || continue
        type_code="$(e2e_run_capture "$copy" "$row/recovery-cat-file.out" "$row/recovery-cat-file.err" git cat-file -t "$commit")"
        if [ "$type_code" = 0 ] && [ "$(sed -n '1p' "$row/recovery-cat-file.out")" = commit ]; then
            printf '%s\n' "$commit" >> "$recovered"
            count=$((count + 1))
        fi
    done < "$candidates"
    if [ "$count" -gt 0 ]; then
        e2e_note "scratch recovery with ord undo --op $undo_op re-exported $count commit(s) and passed ord verify and git fsck --strict"
    fi
    return 0
}

# A commit counts as retained when a Git ref or HEAD reaches it, when its full
# Git_ID is in the Repository's Mapping (`ord git mapping`), when the legacy
# current-ancestry ord log shows it as mapped, or when scratch undo recovery
# re-exports it. An object that is only still in .git/objects does not count:
# git gc can drop it.
e2e_check_commit_retention() {
    local repo="$1" union="$2" row="$3" case_name="${4:-}"
    local reachable="$row/reachable-after" ord_log="$row/ord-log-after" missing="$row/missing-commits"
    local mapping="$row/ord-mapping-after"
    local candidates="$row/candidate-missing-commits" recovered="$row/recovered-commits"
    : > "$candidates"
    : > "$recovered"
    : > "$missing"
    if ! e2e_reachable_commits "$repo" "$reachable"; then
        e2e_problem "could not enumerate reachable Git commits after sync"
        return
    fi
    local map_code
    map_code="$(e2e_run_capture "$repo" "$mapping" "$row/ord-mapping.err" "$E2E_ORD_BIN" git mapping)"
    if [ "$map_code" != 0 ]; then
        e2e_problem "could not read ord git mapping while checking commit retention: $(e2e_first_line "$row/ord-mapping.err")"
        return
    fi
    local log_code
    log_code="$(e2e_run_capture "$repo" "$ord_log" "$row/ord-log.err" "$E2E_ORD_BIN" log)"
    if [ "$log_code" != 0 ]; then
        e2e_problem "could not read ord log while checking commit retention: $(e2e_first_line "$row/ord-log.err")"
        return
    fi
    awk '
        phase == 1 {
            sub(/\r$/, "")
            if ($0 != "") keep[$0] = 1
            next
        }
        phase == 2 {
            sub(/\r$/, "")
            if (NF > 0 && $1 != "") keep[$1] = 1
            next
        }
        phase == 3 {
            sub(/\r$/, "")
            s = $0
            while ((pos = index(s, "git:")) > 0) {
                s = substr(s, pos + 4)
                if (length(s) >= 12) {
                    log_prefix[substr(s, 1, 12)] = 1
                }
            }
            next
        }
        phase == 4 {
            sub(/\r$/, "")
            if ($0 == "") next
            if ($0 in keep) next
            if (substr($0, 1, 12) in log_prefix) next
            print $0
        }
    ' phase=1 "$reachable" phase=2 "$mapping" phase=3 "$ord_log" phase=4 "$union" > "$candidates"

    # `git gc` may delete an undone commit from `.git` even though its signed
    # export record is retained. That case cannot be checked by object
    # existence or by the current-ancestry log, so prove recovery in a copy.
    if [ "$case_name" = gc-after-undo ] && [ -s "$candidates" ]; then
        e2e_verify_undo_recovery "$repo" "$row" "$candidates" "$recovered" || true
    fi
    if [ -s "$candidates" ]; then
        if [ ! -s "$recovered" ]; then
            cp "$candidates" "$missing"
        else
            awk '
                phase == 1 { sub(/\r$/, ""); if ($0 != "") rec[$0] = 1; next }
                phase == 2 { sub(/\r$/, ""); if ($0 != "" && !($0 in rec)) print $0 }
            ' phase=1 "$recovered" phase=2 "$candidates" > "$missing"
        fi
        local commit missing_count=0 first_missing=""
        while IFS= read -r commit; do
            [ -n "$commit" ] || continue
            [ -n "$first_missing" ] || first_missing="$commit"
            missing_count=$((missing_count + 1))
        done < "$missing"
        if [ "$missing_count" -gt 0 ]; then
            e2e_problem "$missing_count commit(s) are neither reachable from a Git ref nor recorded in the ord git mapping, shown as mapped in ord log, nor recovered in a scratch copy; first: $first_missing"
        fi
    fi
}

# Writes one line per file state Git can see: `I <blob> <path>` for each staged
# index entry and `W <blob> <path>` for each tracked or untracked, non-ignored
# working file (symlinks as their link text). Blob IDs come from Git, so
# attributes and core.autocrlf apply as they would for `git add`.
e2e_file_state_ledger() {
    local repo="$1"
    (
        set -o pipefail
        cd "$repo" || exit 1
        git ls-files -s -z | while IFS= read -r -d '' entry; do
            meta="${entry%%$'\t'*}"
            path="${entry#*$'\t'}"
            read -r mode blob _ <<< "$meta"
            printf 'I %s %s\n' "$blob" "$path"
        done || exit 1

        local wt_paths=() wt_kinds=() reg_paths=() reg_blobs=()
        local path wt_pid hash_pid blob_line
        exec 3< <( { git ls-files -z && git ls-files -z -o --exclude-standard; } | LC_ALL=C sort -zu )
        wt_pid=$!
        while IFS= read -r -d '' path <&3; do
            if [ -L "$path" ]; then
                wt_paths+=("$path")
                wt_kinds+=("L")
            elif [ -f "$path" ]; then
                wt_paths+=("$path")
                if [[ "$path" == *$'\n'* ]]; then
                    wt_kinds+=("F1")
                else
                    wt_kinds+=("F")
                    reg_paths+=("$path")
                fi
            fi
        done
        exec 3<&-
        wait "$wt_pid" || exit 1

        if [ "${#reg_paths[@]}" -gt 0 ]; then
            exec 3< <(printf '%s\n' "${reg_paths[@]}" | git hash-object --stdin-paths)
            hash_pid=$!
            while IFS= read -r blob_line <&3; do
                reg_blobs+=("${blob_line%$'\r'}")
            done
            exec 3<&-
            wait "$hash_pid" || exit 1
            [ "${#reg_blobs[@]}" -eq "${#reg_paths[@]}" ] || exit 1
        fi

        local i reg_i=0 blob
        for ((i = 0; i < ${#wt_paths[@]}; i++)); do
            path="${wt_paths[i]}"
            case "${wt_kinds[i]}" in
                L)
                    blob="$(printf '%s' "$(readlink -- "$path")" | git hash-object --stdin)" || exit 1
                    ;;
                F)
                    blob="${reg_blobs[reg_i]}"
                    reg_i=$((reg_i + 1))
                    ;;
                F1)
                    blob="$(git hash-object -- "$path")" || exit 1
                    ;;
            esac
            printf 'W %s %s\n' "$blob" "$path"
        done
    )
}

# Every object a later reader can still get a file state from: objects
# reachable from any Git ref (including refs/stash and refs/ord/), the index,
# the working files, and the trees of commits kept in the Repository (in the
# ord git mapping or proven by scratch undo recovery). Recovered commits are
# read from that copy because the original `.git` may have pruned them exactly
# as the scenario intended; mapped commits pruned without recovery are skipped
# here, so their file states count only if Git still holds them elsewhere.
e2e_retained_blobs() {
    local repo="$1" row="$2" out="$3"
    local reachable="$row/reachable-after" missing="$row/missing-commits" recovered="$row/recovered-commits"
    (
        set -o pipefail
        cd "$repo" || exit 1
        {
            git rev-list --objects --all | cut -d ' ' -f1 || exit 1
            # rev-list does not list submodule links, so read 160000 gitlinks in one batched log pass.
            git log --all --raw --no-abbrev --no-renames -m --root --format='' \
                | awk '$1 ~ /^:/ && $2 == "160000" { print $4 }' || exit 1
            awk '{ print $2 }' "$row/file-states-after-sync" || exit 1
            if [ -f "$row/commits-union" ]; then
                local reachable_in=/dev/null missing_in=/dev/null recovered_in=/dev/null
                local tag commit
                [ -f "$reachable" ] && reachable_in="$reachable"
                [ -f "$missing" ] && missing_in="$missing"
                [ -f "$recovered" ] && recovered_in="$recovered"
                awk '
                    src == "skip" { skip[$0] = 1; next }
                    src == "rec" { rec[$0] = 1; next }
                    $0 == "" || ($0 in skip) { next }
                    ($0 in rec) { print "R " $0; next }
                    { print "L " $0 }
                ' src=skip "$reachable_in" src=skip "$missing_in" src=rec "$recovered_in" src=union "$row/commits-union" \
                | while IFS=' ' read -r tag commit; do
                    if [ "$tag" = R ]; then
                        git -C "$row/recovery-copy" ls-tree -r --full-tree "$commit" | awk '{ print $3 }' || exit 1
                    else
                        git cat-file -e "$commit^{commit}" 2>/dev/null || continue
                        git ls-tree -r --full-tree "$commit" | awk '{ print $3 }' || exit 1
                    fi
                done || exit 1
            fi
        } | LC_ALL=C sort -u
    ) > "$out"
}

# Proves the file states of a rescue Revision named by an interrupted export
# marker through the public restore path. The original row is left alone: the
# restore runs in a scratch copy, and only the blob IDs visible there after the
# restore count as retained.
e2e_rescue_retained_blobs() {
    local repo="$1" row="$2" out="$3"
    local marker="$row/export-marker-before-sync" revision copy code
    : > "$out"
    [ -f "$marker" ] || return 0
    revision="$(sed -n 's/^rescue = //p' "$marker" | sed -n '1p')"
    [ -n "$revision" ] || return 0
    copy="$row/rescue-recovery-copy"
    if [ -e "$copy" ]; then
        e2e_note "scratch rescue-restore copy already exists: $copy"
        return 0
    fi
    if ! cp -a "$repo" "$copy"; then
        e2e_note "could not copy the repository for scratch rescue restore"
        return 0
    fi
    code="$(e2e_run_capture "$copy" "$row/rescue-restore.out" "$row/rescue-restore.err" "$E2E_ORD_BIN" restore --from "$revision")"
    if [ "$code" != 0 ]; then
        e2e_note "scratch rescue restore from $revision failed: $(e2e_first_line "$row/rescue-restore.err")"
        return 0
    fi
    if ! e2e_file_state_ledger "$copy" > "$row/rescue-file-states" 2>"$row/rescue-file-states.err"; then
        e2e_note "could not capture the scratch rescue-restore file-state ledger: $(e2e_first_line "$row/rescue-file-states.err")"
        return 0
    fi
    awk '{ print $2 }' "$row/rescue-file-states" | LC_ALL=C sort -u > "$out"
    e2e_note "scratch restore of rescue Revision $revision retained $(wc -l < "$out" | tr -d ' ') file state blob(s)"
}

e2e_filter_unretained_file_states() {
    local retained="$1" states="$2" out="$3"
    local retained_in=/dev/null
    [ -f "$retained" ] && retained_in="$retained"
    awk '
        src == "retained" { seen[$0] = 1; next }
        $2 == "" { next }
        !($2 in seen) { print }
    ' src=retained "$retained_in" src=states "$states" > "$out"
}

e2e_check_file_state_retention() {
    local repo="$1" row="$2"
    local lost="$row/lost-file-states" kind blob path
    : > "$lost"
    if ! e2e_file_state_ledger "$repo" > "$row/file-states-after-sync" 2>"$row/file-states-after-sync.err"; then
        e2e_problem "could not capture the post-sync file-state ledger: $(e2e_first_line "$row/file-states-after-sync.err")"
        return
    fi
    if ! e2e_retained_blobs "$repo" "$row" "$row/retained-blobs" 2>"$row/retained-blobs.err"; then
        e2e_problem "could not enumerate retained Git objects after sync: $(e2e_first_line "$row/retained-blobs.err")"
        return
    fi
    cat "$row/file-states-before" "$row/file-states-after-steps" 2>/dev/null | LC_ALL=C sort -u > "$row/file-states-union"
    e2e_filter_unretained_file_states "$row/retained-blobs" "$row/file-states-union" "$lost"
    if [ -s "$lost" ]; then
        e2e_rescue_retained_blobs "$repo" "$row" "$row/rescue-retained-blobs"
        if [ -s "$row/rescue-retained-blobs" ]; then
            cp "$lost" "$row/lost-file-states-before-rescue"
            e2e_filter_unretained_file_states "$row/rescue-retained-blobs" "$row/lost-file-states-before-rescue" "$lost"
        fi
    fi
    if [ -s "$lost" ]; then
        read -r kind blob path < "$lost"
        e2e_problem "$(wc -l < "$lost" | tr -d ' ') file state(s) are in neither the working tree, the index, a Git ref, a commit kept in the Repository, nor a rescue Revision proven by scratch restore; first: $([ "$kind" = I ] && printf staged || printf working) $path ($blob)"
    fi
}

e2e_run_drift_row() {
    local line="$1" index="$2"
    local case_name expected steps row repo remote code union result evidence states needs_remote=0
    IFS=$'\t' read -r case_name expected steps <<< "$line"
    row="$E2E_WORK/rows/drift/$(printf '%03d' "$index")-$case_name"
    repo="$row/colocated"
    remote="$row/remote.git"
    E2E_ROW_PROBLEMS=()
    E2E_ROW_NOTES=()

    if e2e_needs_remote "$case_name" "" "$steps"; then
        needs_remote=1
    fi

    mkdir -p "$row" || e2e_problem "could not create row directory $row"
    if ! e2e_prepare_drift_repo "$row" "$needs_remote" >"$row/prepare.log" 2>&1; then
        e2e_problem "fixture setup failed"
    else
        e2e_collect_commit_ledger "$repo" "$row/commits-before"
        e2e_file_state_ledger "$repo" > "$row/file-states-before" 2>"$row/file-states-before.err" || e2e_problem "could not capture the pre-drift file-state ledger"
        code="$(e2e_run_eval "$repo" "$steps" "$row/steps.out" "$row/steps.err" "$remote" "$row" "")"
        [ "$code" = 0 ] || e2e_problem "drift steps exited $code: $(e2e_first_line "$row/steps.err")"
        e2e_collect_commit_ledger "$repo" "$row/commits-after-steps"
        {
            cat "$row/commits-before"
            cat "$row/commits-after-steps"
            [ ! -f "$row/commits-explicit" ] || cat "$row/commits-explicit"
        } | LC_ALL=C sort -u > "$row/commits-union"
        union="$row/commits-union"
        e2e_file_state_ledger "$repo" > "$row/file-states-after-steps" 2>"$row/file-states-after-steps.err" || e2e_problem "could not capture the post-drift file-state ledger"
        if [ -f "$repo/.ord/git/export-pending" ] && ! cp "$repo/.ord/git/export-pending" "$row/export-marker-before-sync"; then
            e2e_problem "could not preserve the pre-recovery export marker"
        fi

        code="$(e2e_run_capture "$repo" "$row/ord-sync.out" "$row/ord-sync.err" "$E2E_ORD_BIN" git sync)"
        if [ "$code" != 0 ]; then
            e2e_problem "ord git sync failed after the drift case (import may be unavailable until task 6.1 lands): $(e2e_first_line "$row/ord-sync.err")"
        fi
        code="$(e2e_run_capture "$repo" "$row/ord-verify.out" "$row/ord-verify.err" "$E2E_ORD_BIN" verify)"
        [ "$code" = 0 ] || e2e_problem "ord verify failed: $(e2e_first_line "$row/ord-verify.err")"
        code="$(e2e_run_capture "$repo" "$row/git-fsck.out" "$row/git-fsck.err" git fsck --strict)"
        [ "$code" = 0 ] || e2e_problem "git fsck --strict failed: $(e2e_first_line "$row/git-fsck.err")"
        e2e_check_commit_retention "$repo" "$union" "$row" "$case_name"
        e2e_check_file_state_retention "$repo" "$row"
    fi

    local row_status record
    if [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ]; then
        result='pass'
        states="$(wc -l < "$row/file-states-union" 2>/dev/null | tr -d ' ')"
        evidence="commit ledger retained; all $states working and staged file states from before and after the drift retained; ord verify and git fsck --strict passed"
        row_status=ok
    else
        result='failure'
        evidence="$(e2e_join_problems)"
        row_status=fail
        E2E_DRIFT_FAILURES=$((E2E_DRIFT_FAILURES + 1))
    fi
    record="$case_name|$expected|$result|$evidence"
    printf '%s\n' "$record" > "$row/result.line"
    printf '%s\n' "$row_status" > "$row/result.status"
    E2E_DRIFT_RESULTS+=("$record")
}

e2e_run_drift_matrix() {
    local drift_file line case_name expected index=0 jobs="${E2E_JOBS:-1}"
    local planned_lines=() planned_cases=() planned_expected=() planned_rows=()
    drift_file="$(e2e_drift_file)"
    while IFS= read -r line; do
        case "$line" in
            case$'\t'expected$'\t'steps) continue ;;
        esac
        index=$((index + 1))
        case_name="${line%%$'\t'*}"
        local rest="${line#*$'\t'}"
        expected="${rest%%$'\t'*}"
        planned_lines+=("$line")
        planned_cases+=("$case_name")
        planned_expected+=("$expected")
        planned_rows+=("$E2E_WORK/rows/drift/$(printf '%03d' "$index")-$case_name")
    done < "$drift_file"

    local i row_index
    if [ "$jobs" -le 1 ]; then
        for ((i = 0; i < ${#planned_lines[@]}; i++)); do
            row_index=$((i + 1))
            e2e_log "drift row $row_index: ${planned_cases[i]}"
            e2e_run_drift_row "${planned_lines[i]}" "$row_index"
        done
        return 0
    fi

    for ((i = 0; i < ${#planned_lines[@]}; i++)); do
        row_index=$((i + 1))
        e2e_wait_for_worker_slot "$jobs"
        e2e_log "drift row $row_index: ${planned_cases[i]}"
        (
            trap - EXIT INT TERM
            E2E_ACTIVE_PIDS=()
            e2e_run_drift_row "${planned_lines[i]}" "$row_index"
        ) &
        E2E_ACTIVE_PIDS+=("$!")
    done
    e2e_wait_all_workers

    local row result_line row_status
    for ((i = 0; i < ${#planned_rows[@]}; i++)); do
        row="${planned_rows[i]}"
        if [ -f "$row/result.line" ] && [ -f "$row/result.status" ]; then
            IFS= read -r result_line < "$row/result.line"
            IFS= read -r row_status < "$row/result.status"
            E2E_DRIFT_RESULTS+=("$result_line")
            if [ "$row_status" != ok ]; then
                E2E_DRIFT_FAILURES=$((E2E_DRIFT_FAILURES + 1))
            fi
        else
            E2E_DRIFT_RESULTS+=("${planned_cases[i]}|${planned_expected[i]}|failure|worker exited abnormally before writing row result")
            E2E_DRIFT_FAILURES=$((E2E_DRIFT_FAILURES + 1))
        fi
    done
}

e2e_prepare_ide_pair() {
    local row="$1" phase="$2"
    case "$phase" in
        save) setup='printf "ide save\n" > ide-save.txt; ord save -m "experiment: IDE save"' ;;
        undo) setup='printf "ide undo\n" > ide-undo.txt; ord save -m "experiment: IDE undo"; ord undo' ;;
        drift) setup='printf "ide drift\n" > ide-drift.txt; git add ide-drift.txt; git commit -q -m "IDE drift commit"' ;;
        *) setup='-' ;;
    esac
    e2e_prepare_pair "$row" "$setup"
}

# A colocated status run with --ignored lists the excluded /.ord/ directory as
# ignored (docs/m3/README.md#git-status-and-git-add). Removes exactly that entry,
# in short, porcelain v1 or v2 form, NUL- or newline-terminated.
e2e_strip_ord_ignored() {
    LC_ALL=C sed -e 's#^!! \.ord/\x00##' -e 's#\x00!! \.ord/\x00#\x00#g' -e 's#^! \.ord/\x00##' -e 's#\x00! \.ord/\x00#\x00#g' \
        -e '/^!\{1,2\} \.ord\/$/d' "$1" > "$2"
}

e2e_run_ide_file() {
    local ide="$1" file="$2"
    local phases=(save undo drift) phase failures=0 comparisons=0 documented=0 row code_c code_p line_number=0 line
    mkdir -p "$E2E_WORK/rows/ide" || return 1
    for phase in "${phases[@]}"; do
        row="$E2E_WORK/rows/ide/$ide-$phase"
        if ! e2e_prepare_ide_pair "$row" "$phase" >"$row.prepare.log" 2>&1; then
            failures=$((failures + 1))
            continue
        fi
        while IFS= read -r line; do
            case "$line" in
                ''|'#'*) continue ;;
            esac
            line_number=$((line_number + 1))
            case "$line" in
                git' '*) line="${line#git }" ;;
            esac
            comparisons=$((comparisons + 1))
            code_c="$(e2e_run_eval "$row/colocated" "git $line" "$row-c.out" "$row-c.err" "$row/remote-colocated.git" "$row" "ide")"
            code_p="$(e2e_run_eval "$row/plain" "git $line" "$row-p.out" "$row-p.err" "$row/remote-plain.git" "$row" "ide")"
            e2e_normalize_file "$row-c.out" "$row-c.out.norm" "$row/colocated" "$row/remote-colocated.git" "$E2E_WORK"
            e2e_normalize_file "$row-p.out" "$row-p.out.norm" "$row/plain" "$row/remote-plain.git" "$E2E_WORK"
            e2e_normalize_file "$row-c.err" "$row-c.err.norm" "$row/colocated" "$row/remote-colocated.git" "$E2E_WORK"
            e2e_normalize_file "$row-p.err" "$row-p.err.norm" "$row/plain" "$row/remote-plain.git" "$E2E_WORK"
            if e2e_launch_failed "$code_c" || [ "$code_c" != "$code_p" ] || ! cmp -s "$row-c.err.norm" "$row-p.err.norm"; then
                failures=$((failures + 1))
            elif ! cmp -s "$row-c.out.norm" "$row-p.out.norm"; then
                e2e_strip_ord_ignored "$row-c.out.norm" "$row-c.out.ord"
                if cmp -s "$row-c.out.ord" "$row-p.out.norm"; then
                    documented=$((documented + 1))
                else
                    failures=$((failures + 1))
                fi
            fi
        done < "$file"
    done
    if [ "$failures" -eq 0 ]; then
        if [ "$documented" -gt 0 ]; then
            E2E_IDE_RESULTS+=("$ide|pass|replayed $comparisons captured command lines after save, undo and drift; $documented differed only by listing .ord/ as ignored (documented, docs/m3/README.md#git-status-and-git-add)")
        else
            E2E_IDE_RESULTS+=("$ide|pass|replayed $comparisons captured command lines after save, undo and drift")
        fi
    else
        E2E_IDE_RESULTS+=("$ide|failure|$failures replay failure(s) in $comparisons captured command lines")
        E2E_IDE_FAILURES=$((E2E_IDE_FAILURES + 1))
    fi
}

e2e_run_ide_replay() {
    local ide file
    for ide in vscode jetbrains; do
        file="$E2E_ROOT/scripts/experiment-2/ide/$ide.txt"
        if [ -f "$file" ]; then
            e2e_log "IDE replay: $ide"
            e2e_run_ide_file "$ide" "$file"
        else
            E2E_IDE_RESULTS+=("$ide|not captured|IDE lists not captured yet; Dan's manual IDE session is still needed")
        fi
    done
}

# Pure-bash Markdown table cell escaping; sets E2E_MD_ESCAPED without spawning
# a subshell.
e2e_md_escape_var() {
    local s="$1"
    s="${s//$'\n'/ }"
    s="${s//|/\\|}"
    E2E_MD_ESCAPED="$s"
}

e2e_md_escape() {
    e2e_md_escape_var "$1"
    printf '%s' "$E2E_MD_ESCAPED"
}

e2e_machine_text() {
    local cpu processors system
    if e2e_is_windows; then
        cpu="${PROCESSOR_IDENTIFIER:-unknown CPU}"
        processors="${NUMBER_OF_PROCESSORS:-unknown number of}"
        system="$(uname -srm 2>/dev/null || printf 'Windows')"
    else
        if [ -r /proc/cpuinfo ]; then
            cpu="$(sed -n 's/^model name[[:space:]]*:[[:space:]]*//p' /proc/cpuinfo | sed -n '1p')"
        fi
        [ -n "${cpu:-}" ] || cpu="$(uname -m 2>/dev/null || printf unknown)"
        processors="$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 'unknown number of')"
        system="$(uname -srm 2>/dev/null || printf 'unknown system')"
    fi
    printf '%s; %s logical processors; %s' "$cpu" "$processors" "$system"
}

e2e_write_platform_section() {
    local out="$1" generated="$2" pass_bar="$3" git_version platform machine title total same_count row cmd category result evidence case_name expected ide
    local esc_machine esc_skipped esc_category esc_expected esc_result esc_evidence
    git_version="$("$E2E_GIT_BIN" version 2>/dev/null || printf 'unknown Git')"
    platform="$(e2e_platform)"
    machine="$(e2e_machine_text)"
    total="${#E2E_COMMAND_RESULTS[@]}"
    same_count="$E2E_COMMAND_SAME_OR_DOCUMENTED"
    case "$platform" in
        windows) title='Windows' ;;
        *) title='Linux' ;;
    esac
    {
        printf '## %s\n\n' "$title"
        printf -- '- Generated: `%s`\n' "$generated"
        printf -- '- Git: `%s`\n' "$git_version"
        printf -- '- Platform: `%s`\n' "$platform"
        e2e_md_escape_var "$machine"
        esc_machine="$E2E_MD_ESCAPED"
        printf -- '- Machine: %s\n' "$esc_machine"
        if [ -n "${E2E_SKIPPED_COMMANDS:-}" ]; then
            e2e_md_escape_var "$E2E_SKIPPED_COMMANDS"
            esc_skipped="$E2E_MD_ESCAPED"
            printf -- '- Rows not planned because this Git does not list them: `%s`\n' "$esc_skipped"
        fi
        printf '\n### Pass bar\n\n%s.\n\n' "$pass_bar"
        printf 'Command rows passing as same or documented: %d of %d. Drift failures: %d. IDE replay failures: %d.\n\n' "$same_count" "$total" "$E2E_DRIFT_FAILURES" "$E2E_IDE_FAILURES"
        printf '### Command matrix\n\n'
        printf '| Command | Category | Result | Evidence |\n| --- | --- | --- | --- |\n'
        for row in "${E2E_COMMAND_RESULTS[@]}"; do
            IFS='|' read -r cmd category result evidence <<< "$row"
            e2e_md_escape_var "$category"
            esc_category="$E2E_MD_ESCAPED"
            e2e_md_escape_var "$result"
            esc_result="$E2E_MD_ESCAPED"
            e2e_md_escape_var "$evidence"
            esc_evidence="$E2E_MD_ESCAPED"
            printf '| `%s` | %s | %s | %s |\n' "$cmd" "$esc_category" "$esc_result" "$esc_evidence"
        done
        printf '\n### Drift matrix\n\n'
        printf '| Case | Expected rule | Result | Evidence |\n| --- | --- | --- | --- |\n'
        for row in "${E2E_DRIFT_RESULTS[@]}"; do
            IFS='|' read -r case_name expected result evidence <<< "$row"
            e2e_md_escape_var "$expected"
            esc_expected="$E2E_MD_ESCAPED"
            e2e_md_escape_var "$result"
            esc_result="$E2E_MD_ESCAPED"
            e2e_md_escape_var "$evidence"
            esc_evidence="$E2E_MD_ESCAPED"
            printf '| `%s` | %s | %s | %s |\n' "$case_name" "$esc_expected" "$esc_result" "$esc_evidence"
        done
        printf '\n### IDE replay\n\n'
        printf '| IDE | Result | Evidence |\n| --- | --- | --- |\n'
        for row in "${E2E_IDE_RESULTS[@]}"; do
            IFS='|' read -r ide result evidence <<< "$row"
            e2e_md_escape_var "$result"
            esc_result="$E2E_MD_ESCAPED"
            e2e_md_escape_var "$evidence"
            esc_evidence="$E2E_MD_ESCAPED"
            printf '| %s | %s | %s |\n' "$ide" "$esc_result" "$esc_evidence"
        done
        printf '\n'
    } > "$out"
}

e2e_extract_platform_section() {
    local report="$1" platform="$2" out="$3" begin end count
    begin="<!-- experiment-2:$platform:begin -->"
    end="<!-- experiment-2:$platform:end -->"
    [ -f "$report" ] || return 1
    count="$(grep -Fcx "$begin" "$report" 2>/dev/null || true)"
    [ "$count" = 1 ] || return 1
    count="$(grep -Fcx "$end" "$report" 2>/dev/null || true)"
    [ "$count" = 1 ] || return 1
    awk -v begin="$begin" -v end="$end" '
        $0 == begin { inside = 1; next }
        $0 == end { inside = 0; next }
        inside { print }
    ' "$report" > "$out"
    [ -s "$out" ]
}

e2e_write_placeholder_section() {
    local platform="$1" out="$2" title
    case "$platform" in
        windows) title='Windows' ;;
        *) title='Linux' ;;
    esac
    printf '## %s\n\nNo %s run has been merged into this report yet.\n' "$title" "$title" > "$out"
}

e2e_write_combined_report() {
    local linux_section="$1" windows_section="$2" report="$3" generated="$4" tmp
    mkdir -p "$(dirname "$report")"
    tmp="$report.tmp.$$"
    {
        printf '# Experiment 2: colocated Git compatibility\n\n'
        printf 'Generated by `scripts/experiment-2.sh`; last merge or run at `%s`.\n\n' "$generated"
        printf 'Absolute scratch paths are normalized in comparisons. User refs are compared exactly; `refs/ord/` is the bridge-owned namespace and is checked through the drift and retention rules rather than as a plain-Git ref. `.git/config` and `.git/hooks` are compared after normalization of the row-local bare-remote path.\n\n'
        printf '<!-- experiment-2:linux:begin -->\n'
        cat "$linux_section"
        printf '\n<!-- experiment-2:linux:end -->\n\n'
        printf '<!-- experiment-2:windows:begin -->\n'
        cat "$windows_section"
        printf '\n<!-- experiment-2:windows:end -->\n'
    } > "$tmp"
    mv "$tmp" "$report"
}

e2e_write_report() {
    local report="$1" generated platform pass_bar current other linux_section windows_section
    generated="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    platform="$(e2e_platform)"
    if [ "$E2E_COMMAND_FAILURES" -eq 0 ] && [ "$E2E_DRIFT_FAILURES" -eq 0 ] && [ "$E2E_IDE_FAILURES" -eq 0 ]; then
        pass_bar='PASS: every command is same as plain Git or documented, and no drift case loses a commit or file state'
    else
        pass_bar="FAIL: $E2E_COMMAND_FAILURES command row(s), $E2E_DRIFT_FAILURES drift row(s), $E2E_IDE_FAILURES IDE replay(s) failed"
    fi
    current="$E2E_WORK/section-$platform.md"
    linux_section="$E2E_WORK/section-linux-final.md"
    windows_section="$E2E_WORK/section-windows-final.md"
    e2e_write_platform_section "$current" "$generated" "$pass_bar"
    if [ "$platform" = linux ]; then
        cp "$current" "$linux_section"
        if ! e2e_extract_platform_section "$report" windows "$windows_section"; then
            e2e_write_placeholder_section windows "$windows_section"
        fi
    else
        cp "$current" "$windows_section"
        if ! e2e_extract_platform_section "$report" linux "$linux_section"; then
            e2e_write_placeholder_section linux "$linux_section"
        fi
    fi
    e2e_write_combined_report "$linux_section" "$windows_section" "$report" "$generated"
}

e2e_merge_platform_report() {
    local platform="$1" incoming="$2" report="$3" tmp generated linux_section windows_section current other
    case "$platform" in
        linux|windows) ;;
        *) e2e_error "unknown platform for report merge: $platform"; return 2 ;;
    esac
    [ -f "$incoming" ] || { e2e_error "incoming report does not exist: $incoming"; return 1; }
    tmp="$(mktemp -d)" || return 1
    current="$tmp/current.md"
    linux_section="$tmp/linux.md"
    windows_section="$tmp/windows.md"
    if ! e2e_extract_platform_section "$incoming" "$platform" "$current"; then
        rm -rf "$tmp" 2>/dev/null || true
        e2e_error "incoming report has no well-formed $platform section"
        return 1
    fi
    if [ "$platform" = linux ]; then
        cp "$current" "$linux_section"
        other=windows
        if ! e2e_extract_platform_section "$report" windows "$windows_section"; then
            e2e_write_placeholder_section windows "$windows_section"
        fi
    else
        cp "$current" "$windows_section"
        other=linux
        if ! e2e_extract_platform_section "$report" linux "$linux_section"; then
            e2e_write_placeholder_section linux "$linux_section"
        fi
    fi
    generated="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    e2e_write_combined_report "$linux_section" "$windows_section" "$report" "$generated"
    rm -rf "$tmp" 2>/dev/null || true
    e2e_log "merged the $platform section into $report (kept $other)"
}

e2e_write_fixture_failure_report() {
    local report="$1" log_excerpt
    log_excerpt="$(tail -n 20 "$E2E_WORK/base-fixture.log" 2>/dev/null | tr '\n' ' ')"
    E2E_COMMAND_RESULTS=()
    E2E_DRIFT_RESULTS=()
    E2E_IDE_RESULTS=()
    E2E_COMMAND_FAILURES=1
    E2E_DRIFT_FAILURES=0
    E2E_IDE_FAILURES=0
    E2E_COMMAND_SAME_OR_DOCUMENTED=0
    e2e_write_report "$report"
    e2e_error "could not build the colocated fixture; harness scaffolding is present but no matrix row ran. Last fixture log text: $log_excerpt"
}

e2e_run_all() {
    E2E_WORK="$1"
    E2E_GIT_BIN="$2"
    E2E_ORD_BIN="$3"
    local report="$4"
    E2E_COMMAND_RESULTS=()
    E2E_DRIFT_RESULTS=()
    E2E_IDE_RESULTS=()
    E2E_COMMAND_FAILURES=0
    E2E_DRIFT_FAILURES=0
    E2E_IDE_FAILURES=0
    E2E_COMMAND_SAME_OR_DOCUMENTED=0
    e2e_validate_supervisor || return 2
    e2e_validate_jobs "${E2E_JOBS:-}" || return 2
    mkdir -p "$E2E_WORK/rows/commands" "$E2E_WORK/rows/drift" "$E2E_WORK/rows/ide"
    e2e_prepare_environment "$E2E_WORK"
    e2e_log 'building the deterministic colocated fixture'
    set +e
    e2e_build_base_fixture
    fixture_code=$?
    set -e
    if [ "$fixture_code" -ne 0 ]; then
        e2e_write_fixture_failure_report "$report"
        return 1
    fi
    E2E_BASE_COLOCATED="$E2E_WORK/base-colocated"
    E2E_BASE_PLAIN="$E2E_WORK/base-plain"
    E2E_BASE_REMOTE="$E2E_WORK/base-remote.git"
    cp -a "$E2E_BASE_COLOCATED" "$E2E_BASE_PLAIN"
    e2e_strip_ord_from_plain "$E2E_BASE_PLAIN"
    e2e_capture_base_fingerprints || true
    git clone -q --bare "$E2E_BASE_COLOCATED" "$E2E_BASE_REMOTE"
    e2e_log "running the command matrix (jobs=$E2E_JOBS)"
    e2e_run_command_matrix
    e2e_log "running the drift matrix (jobs=$E2E_JOBS)"
    e2e_run_drift_matrix
    e2e_log 'running the IDE replay'
    e2e_run_ide_replay
    e2e_write_report "$report"
    if [ "$E2E_COMMAND_FAILURES" -eq 0 ] && [ "$E2E_DRIFT_FAILURES" -eq 0 ] && [ "$E2E_IDE_FAILURES" -eq 0 ]; then
        e2e_log "PASS; wrote $report"
        return 0
    fi
    e2e_error "FAIL: $E2E_COMMAND_FAILURES command row(s), $E2E_DRIFT_FAILURES drift row(s), $E2E_IDE_FAILURES IDE replay(s) failed; wrote $report"
    return 1
}
