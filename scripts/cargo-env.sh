#!/usr/bin/env sh
# Shared POSIX-compatible Cargo environment helper. Source from scripts/check.sh
# and .githooks/pre-commit so both use identical linker and sccache settings and
# preserve Cargo build fingerprints across commits and full checks.

# Use mold when installed on x86-64 Linux without breaking hosts that lack it.
# Probe a link through the effective linker driver first: older compilers (for
# example unpatched GCC 11) reject -fuse-ld=mold, so keep the default linker
# when the probe fails.
_cargo_env_mold_link_works() (
    driver="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-cc}"
    dir="$(mktemp -d)" || exit 1
    rc=0
    printf 'int main(void) { return 0; }\n' >"$dir/probe.c"
    "$driver" -fuse-ld=mold "$dir/probe.c" -o "$dir/probe" >/dev/null 2>&1 || rc=$?
    rm -rf "$dir"
    exit "$rc"
)

_cargo_env_os="$(uname -s 2>/dev/null || printf '%s' "${OS:-}")"
_cargo_env_arch="$(uname -m 2>/dev/null || true)"

case "$_cargo_env_os" in
    Linux)
        if [ "$_cargo_env_arch" = "x86_64" ] \
            && [ -z "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}" ] \
            && command -v mold >/dev/null 2>&1 \
            && _cargo_env_mold_link_works; then
            export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-fuse-ld=mold"
        fi
        ;;
    MINGW*|MSYS*|CYGWIN*|Windows_NT)
        if [ -z "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER:-}" ]; then
            if command -v lld-link >/dev/null 2>&1; then
                export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER="lld-link"
            elif command -v rustc >/dev/null 2>&1; then
                if _cargo_env_sysroot="$(rustc --print sysroot 2>/dev/null)"; then
                    _cargo_env_cr="$(printf '\r')"
                    _cargo_env_sysroot="${_cargo_env_sysroot%"$_cargo_env_cr"}"
                    if [ -n "$_cargo_env_sysroot" ]; then
                        _cargo_env_sysroot_bin="$_cargo_env_sysroot/lib/rustlib/x86_64-pc-windows-msvc/bin"
                        if [ -f "$_cargo_env_sysroot_bin/gcc-ld/lld-link.exe" ]; then
                            export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER="$_cargo_env_sysroot_bin/gcc-ld/lld-link.exe"
                        elif [ -f "$_cargo_env_sysroot_bin/rust-lld.exe" ]; then
                            export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER="$_cargo_env_sysroot_bin/rust-lld.exe"
                        fi
                    fi
                fi
            fi
        fi
        ;;
esac

# Detect a live sccache server without starting one or blocking builds when
# sccache is absent or offline.
_cargo_env_sccache_live() (
    _sccache_bin="$1"
    _stats="$("$_sccache_bin" --show-stats --stats-format=json 2>/dev/null)" || exit 1
    [ -n "$_stats" ] || exit 1
    if command -v jq >/dev/null 2>&1; then
        printf '%s\n' "$_stats" | jq -e 'type == "object" and (.effective_cache_mode | type == "string" and length > 0)' >/dev/null 2>&1
        exit $?
    elif command -v python3 >/dev/null 2>&1; then
        printf '%s\n' "$_stats" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
mode = data.get("effective_cache_mode") if isinstance(data, dict) else None
sys.exit(0 if isinstance(mode, str) and len(mode) > 0 else 1)
' >/dev/null 2>&1
        exit $?
    fi
    # Minimal POSIX fallback when neither jq nor python3 is on PATH.
    _compact="$(printf '%s' "$_stats" | tr -d ' \t\r\n')"
    case "$_compact" in
        *'"effective_cache_mode":""'*|*'"effective_cache_mode":null'*)
            exit 1
            ;;
        *'"effective_cache_mode":"'?*'"'*)
            exit 0
            ;;
        *)
            exit 1
            ;;
    esac
)

# sccache bypasses caching when Cargo enables incremental compilation.
if [ -z "${CARGO_INCREMENTAL:-}" ]; then
    case "${RUSTC_WRAPPER:-}:${CARGO_BUILD_RUSTC_WRAPPER:-}" in
        *sccache*)
            export CARGO_INCREMENTAL=0
            ;;
    esac
fi

# Wrap aws-lc-sys C compilation with sccache whenever a live sccache server is
# active and no explicit AWS_LC_SYS_CC override (including empty opt-out) is set.
if [ -z "${AWS_LC_SYS_CC+x}" ]; then
    _cargo_env_sccache_opt_out=0
    if [ -n "${RUSTC_WRAPPER+x}" ] && [ -z "${RUSTC_WRAPPER}" ]; then
        _cargo_env_sccache_opt_out=1
    elif [ -n "${CARGO_BUILD_RUSTC_WRAPPER+x}" ] && [ -z "${CARGO_BUILD_RUSTC_WRAPPER}" ]; then
        _cargo_env_sccache_opt_out=1
    fi
    if [ "$_cargo_env_sccache_opt_out" -eq 0 ]; then
        _cargo_env_sccache=""
        case "${RUSTC_WRAPPER:-}" in
            sccache|*/sccache|sccache.exe|*/sccache.exe)
                _cargo_env_sccache="$RUSTC_WRAPPER"
                ;;
            *)
                case "${CARGO_BUILD_RUSTC_WRAPPER:-}" in
                    sccache|*/sccache|sccache.exe|*/sccache.exe)
                        _cargo_env_sccache="$CARGO_BUILD_RUSTC_WRAPPER"
                        ;;
                    *)
                        if command -v sccache >/dev/null 2>&1; then
                            _cargo_env_sccache="sccache"
                        fi
                        ;;
                esac
                ;;
        esac
        if [ -n "$_cargo_env_sccache" ] && _cargo_env_sccache_live "$_cargo_env_sccache"; then
            # cc-rs splits CC on whitespace, so prefer bare "sccache" when on PATH
            # if the resolved wrapper path contains whitespace.
            case "$_cargo_env_sccache" in
                *[[:space:]]*)
                    if command -v sccache >/dev/null 2>&1; then
                        _cargo_env_sccache="sccache"
                    else
                        _cargo_env_sccache=""
                    fi
                    ;;
            esac
            if [ -n "$_cargo_env_sccache" ]; then
                if [ -n "${CC:-}" ]; then
                    _cargo_env_cc_first="${CC#"${CC%%[![:space:]]*}"}"
                    _cargo_env_cc_first="${_cargo_env_cc_first%%[[:space:]]*}"
                    case "$_cargo_env_cc_first" in
                        sccache|*/sccache|sccache.exe|*/sccache.exe)
                            export AWS_LC_SYS_CC="$CC"
                            ;;
                        *)
                            export AWS_LC_SYS_CC="$_cargo_env_sccache $CC"
                            ;;
                    esac
                elif command -v cc >/dev/null 2>&1; then
                    export AWS_LC_SYS_CC="$_cargo_env_sccache cc"
                elif command -v clang >/dev/null 2>&1; then
                    export AWS_LC_SYS_CC="$_cargo_env_sccache clang"
                elif command -v gcc >/dev/null 2>&1; then
                    export AWS_LC_SYS_CC="$_cargo_env_sccache gcc"
                fi
            fi
        fi
    fi
fi

# Activate a validated prebuilt AWS-LC static prefix when present and not
# explicitly disabled or overridden (read-only on disk; never compiles or writes).
if [ "${ORD_DISABLE_AWS_LC_PREFIX:-0}" != "1" ] && [ -z "${AWS_LC_SYS_SYSTEM_DIR+x}" ]; then
    _cargo_env_prefix_dir="${ORD_AWS_LC_PREFIX_DIR:-${HOME:+$HOME/.cache/aws-lc-prefix}}"
    case "$_cargo_env_prefix_dir" in
        "~"|"~/"*)
            if [ -n "${HOME:-}" ]; then
                _cargo_env_prefix_dir="${HOME}${_cargo_env_prefix_dir#\~}"
            fi
            ;;
    esac
    if [ -n "$_cargo_env_prefix_dir" ] && [ -d "$_cargo_env_prefix_dir" ]; then
        _cargo_env_python=""
        if command -v python3 >/dev/null 2>&1; then
            _cargo_env_python="python3"
        elif command -v python >/dev/null 2>&1; then
            _cargo_env_python="python"
        fi
        _cargo_env_root=""
        if [ -f "./scripts/aws-lc-prefix.py" ] && [ -f "./Cargo.lock" ]; then
            _cargo_env_root="."
        elif command -v git >/dev/null 2>&1; then
            _cargo_env_root="$(git rev-parse --show-toplevel 2>/dev/null || true)"
        fi
        if [ -n "$_cargo_env_python" ] && [ -n "$_cargo_env_root" ] \
            && [ -f "$_cargo_env_root/scripts/aws-lc-prefix.py" ] \
            && [ -f "$_cargo_env_root/Cargo.lock" ]; then
            if _cargo_env_prefix_exports="$("$_cargo_env_python" \
                "$_cargo_env_root/scripts/aws-lc-prefix.py" verify \
                --prefix "$_cargo_env_prefix_dir" \
                --cargo-lock "$_cargo_env_root/Cargo.lock" \
                --cargo-toml "$_cargo_env_root/Cargo.toml" \
                --cargo-config "$_cargo_env_root/.cargo/config.toml" \
                --allow-missing \
                --shell-env sh 2>/dev/null)"; then
                if [ -n "$_cargo_env_prefix_exports" ]; then
                    eval "$_cargo_env_prefix_exports"
                fi
            fi
        fi
    fi
fi

unset _cargo_env_os _cargo_env_arch _cargo_env_sysroot _cargo_env_cr _cargo_env_sysroot_bin \
    _cargo_env_sccache_opt_out _cargo_env_sccache _cargo_env_cc_first \
    _cargo_env_prefix_dir _cargo_env_python _cargo_env_root _cargo_env_prefix_exports
unset -f _cargo_env_mold_link_works _cargo_env_sccache_live
