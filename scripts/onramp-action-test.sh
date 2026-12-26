#!/usr/bin/env bash
# Runs the Sign_Action's script, actions/sign/run.sh, on this machine with a
# faked GitHub environment and the Stand_In_Gh first on PATH (signing on-ramp,
# Requirement 13.6). Nothing reaches GitHub: the Stand_In_Gh only records its
# calls, and the script refuses to run if `gh` would resolve to anything else.
#
#   scripts/onramp-action-test.sh [default|strict]
#
# PQVCS_SIGN_BIN may name a built pqvcs-sign; otherwise this builds one.
# Exits non-zero on the first failed check.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(pwd)"
profile="${1:-default}"
case "$profile" in default | strict) ;; *) echo "usage: $0 [default|strict]" >&2; exit 2 ;; esac

if [ -z "${PQVCS_SIGN_BIN-}" ]; then
    cargo build --locked -q -p pqvcs-sign
    PQVCS_SIGN_BIN="$root/target/debug/pqvcs-sign"
fi
bin="$PQVCS_SIGN_BIN"

tmp="$(mktemp -d)"
mkdir -p "$tmp/runner-temp"
trap 'rm -rf "$tmp"' EXIT

# The Stand_In_Gh, taken from the one copy in the CLI tests' helpers.
mkdir -p "$tmp/stand-in/bin"
sed -n '/^pub const STAND_IN_GH_SCRIPT: &str = r#"/,/^"#;$/p' \
    crates/pqvcs-sign-test-support/src/lib.rs | sed '1s/.*r#"//; $d' > "$tmp/stand-in/bin/gh-real"
cat > "$tmp/stand-in/bin/gh" <<'EOF'
#!/bin/sh
"$(dirname "$0")/gh-real" "$@"
status=$?
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
if [ "${1-}" = release ] && [ "${2-}" = upload ]; then
    after_dashdash=0
    positional=0
    for arg in "$@"; do
        if [ "$after_dashdash" = 0 ]; then
            [ "$arg" = -- ] && after_dashdash=1
            continue
        fi
        positional=$((positional + 1))
        [ "$positional" = 1 ] && continue
        file=$arg
        case $file in
            '#'*) ;;
            *'#'*) file=${file%%#*} ;;
        esac
        if [ ! -f "$file" ]; then
            printf '%s\n' "stand-in gh: $file does not exist" >&2
            exit 1
        fi
        basename -- "$file" >> "$STAND_IN_GH_RECORD.upload-asset-names"
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum -- "$file" | awk '{print $1}' >> "$STAND_IN_GH_RECORD.upload-sha256"
        else
            shasum -a 256 -- "$file" | awk '{print $1}' >> "$STAND_IN_GH_RECORD.upload-sha256"
        fi
    done
fi
exit 0
EOF
chmod 755 "$tmp/stand-in/bin/gh" "$tmp/stand-in/bin/gh-real"
test_path="$tmp/stand-in/bin:$PATH"
if [ "$(PATH="$test_path" command -v gh)" != "$tmp/stand-in/bin/gh" ]; then
    echo "onramp-action-test: gh does not resolve to the Stand_In_Gh; refusing to run" >&2
    exit 1
fi

bash_bin="${BASH:-bash}"
case "$bash_bin" in
/*) ;;
*) bash_bin="$(command -v "$bash_bin")" ;;
esac

jq_bin="$(command -v jq || true)"
if [ -z "$jq_bin" ]; then
    echo "onramp-action-test: jq is not on PATH; refusing to run" >&2
    exit 1
fi
mkdir -p "$tmp/path-jq-only"
ln -s "$jq_bin" "$tmp/path-jq-only/jq"

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$1" | awk '{print $1}'
    else
        shasum -a 256 -- "$1" | awk '{print $1}'
    fi
}

passed=0
check() {
    local what="$1"
    shift
    if "$@"; then
        passed=$((passed + 1))
        echo "ok: $what"
    else
        echo "FAILED: $what" >&2
        exit 1
    fi
}

# The throwaway key, from keygen, never from a repository secret.
"$bin" keygen --profile "$profile" --out "$tmp/key" > "$tmp/keygen.out"
key="$(cat "$tmp/key")"
key_id="$(awk '/^Created CI signing key/ { print $5 }' "$tmp/keygen.out")"
repo="Ordinality-Labs/ordinality"

# A shared fixture template copied into each workspace: random bytes, an empty
# file, a file in a subdirectory and a file whose name starts with '-'.
template_ws="$tmp/template-ws"
mkdir -p "$template_ws/dist/sub"
head -c 100000 /dev/urandom > "$template_ws/dist/random.bin"
: > "$template_ws/dist/empty.txt"
echo "nested" > "$template_ws/dist/sub/nested.txt"
echo "dash" > "$template_ws/dist/-x"

new_workspace() {
    ws="$tmp/ws-$1"
    cp -a "$template_ws" "$ws"
    record="$tmp/record-$1"
    output="$tmp/output-$1"
    log="$tmp/log-$1"
    deferred_record="$tmp/deferred-record-$1"
    : > "$output"
}

use_readonly_workspace() {
    ws="$1"
    local case_name="$2"
    record="$tmp/record-$case_name"
    output="$tmp/output-$case_name"
    log="$tmp/log-$case_name"
    deferred_record="$tmp/deferred-record-$case_name"
    : > "$output"
}

# Runs run.sh in the current workspace. Extra VAR=value arguments override
# the defaults: a push to a branch, upload: release, tag onramp-test-v0.
run_action() {
    env -u PQVCS_SIGNING_KEY -u CI -u STAND_IN_GH_NO_RELEASE -u STAND_IN_GH_FAIL \
        PATH="$test_path" \
        STAND_IN_GH_RECORD="$record" \
        PQVCS_SIGN_BIN="$bin" \
        GITHUB_WORKSPACE="$ws" \
        GITHUB_OUTPUT="$output" \
        GITHUB_SERVER_URL=https://github.com \
        GITHUB_REPOSITORY="$repo" \
        GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 \
        GITHUB_RUN_ID=42 \
        GITHUB_RUN_ATTEMPT=1 \
        RUNNER_TEMP="$tmp/runner-temp" \
        GITHUB_EVENT_NAME=push \
        GITHUB_REF_TYPE=branch \
        GITHUB_REF_NAME=onramp-test \
        GH_TOKEN=fake-token \
        INPUT_KEY="$key" \
        INPUT_FILES=$'dist/*\ndist/**/nested.txt\n' \
        INPUT_HASH=sha384 \
        INPUT_TAG=onramp-test-v0 \
        INPUT_UPLOAD=release \
        INPUT_OVERWRITE=false \
        INPUT_DRY_RUN=false \
        INPUT_OUTPUT_DIR= \
        RELEASE_TAG= \
        "$@" \
        "$bash_bin" "$root/actions/sign/run.sh"
}

run_validate_only() {
    env -u PQVCS_SIGNING_KEY -u PQVCS_SIGN_BIN -u CI -u STAND_IN_GH_NO_RELEASE -u STAND_IN_GH_FAIL \
        PATH="$test_path" \
        STAND_IN_GH_RECORD="$record" \
        GITHUB_WORKSPACE="$ws" \
        GITHUB_OUTPUT="$output" \
        GITHUB_SERVER_URL=https://github.com \
        GITHUB_REPOSITORY="$repo" \
        GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 \
        GITHUB_RUN_ID=42 \
        GITHUB_RUN_ATTEMPT=1 \
        RUNNER_TEMP="$tmp/runner-temp" \
        GITHUB_EVENT_NAME=push \
        GITHUB_REF_TYPE=branch \
        GITHUB_REF_NAME=onramp-test \
        GH_TOKEN=fake-token \
        INPUT_KEY="$key" \
        INPUT_FILES=$'dist/*\ndist/**/nested.txt\n' \
        INPUT_HASH=sha384 \
        INPUT_TAG=onramp-test-v0 \
        INPUT_UPLOAD=release \
        INPUT_OVERWRITE=false \
        INPUT_DRY_RUN=false \
        INPUT_OUTPUT_DIR= \
        RELEASE_TAG= \
        "$@" \
        "$bash_bin" "$root/actions/sign/run.sh" --validate-only
}

# The recorded gh calls, one per line: arguments, then the env line.
calls() {
    [ -f "$record" ] || return 0
    awk '/^---$/ { print line; line = ""; next } { line = (line == "" ? $0 : line " " $0) }' "$record"
}

no_calls() { [ -z "$(calls)" ]; }
no_key_in_gh_env() { ! calls | grep -v 'PQVCS_SIGNING_KEY=unset INPUT_KEY=unset$' | grep -q .; }
output_value() { awk -v k="$1" '$0 ~ "^"k"=" { sub("^"k"=", ""); print }' "$output"; }
output_lines() {
    awk -v k="$1" '
        $0 ~ "^"k"<<" { d = substr($0, length(k) + 3); inside = 1; next }
        inside && $0 == d { inside = 0; next }
        inside { print }' "$output"
}
expected_sigs="dist/-x.pqsig dist/empty.txt.pqsig dist/random.bin.pqsig dist/sub/nested.txt.pqsig"
sorted_sigs() { output_lines signatures | sort | tr '\n' ' ' | sed 's/ $//'; }
verify_all() {
    local sig files=()
    while IFS= read -r sig; do
        [ -n "$sig" ] || continue
        files+=("$ws/${sig%.pqsig}")
    done < <(output_lines signatures)
    [ "${#files[@]}" -gt 0 ] || return 1
    "$bin" verify --quiet --key "$key_id" -- "${files[@]}"
}
unique_uploaded_assets() {
    local count="$1" duplicates
    [ -f "$record.upload-asset-names" ] || return 1
    [ "$(wc -l < "$record.upload-asset-names" | tr -d '[:space:]')" = "$count" ] || return 1
    duplicates="$(sort "$record.upload-asset-names" | uniq -d)"
    [ -z "$duplicates" ]
}
run_deferred_upload_notice() {
    local cmd
    cmd="$(sed -n 's/^::notice::.*attach them with: //p' "$log" | tail -n 1)"
    [ -n "$cmd" ] || return 1
    : > "$deferred_record"
    (cd "$ws" && STAND_IN_GH_RECORD="$deferred_record" PATH="$test_path" "$bash_bin" -c "$cmd") > /dev/null 2>&1
}
deferred_notice_has_no_runner_temp() {
    local notice
    notice="$(grep '^::notice::' "$log" | tail -n 1)"
    [ -n "$notice" ] || return 1
    [[ "$notice" != *"$tmp/runner-temp"* ]]
}

# 1. Dry run: signs and verifies, prints the upload command, runs no gh.
group_dry_run() {
    new_workspace dry-run
    run_action INPUT_DRY_RUN=true > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "dry run runs no gh command" no_calls
    check "dry run prints the upload command" grep -q '^dry run: would run: gh release upload --repo Ordinality-Labs/ordinality -- onramp-test-v0 ' "$log"
    check "outputs list every signature" test "$(sorted_sigs)" = "$expected_sigs"
    check "key-id output is the key's Key_ID" test "$(output_value key-id)" = "$key_id"
    check "digests output has one line per file" test "$(output_lines digests | grep -c '^sha384:')" = 4
    check "every signature verifies" verify_all
}

# 2. upload: release records exactly one upload, without --clobber.
group_upload() {
    new_workspace upload
    run_action > "$log" 2>&1 || { cat "$log"; exit 1; }
    local upload_args
    upload_args="release upload --repo $repo -- onramp-test-v0 $(output_lines signatures | tr '\n' ' ')env PQVCS_SIGNING_KEY=unset INPUT_KEY=unset"
    check "exactly one gh call: the upload" test "$(calls)" = "$upload_args"
    check "the -x file is passed after --" bash -c 'calls="$1"; [[ "$calls" == *" -- onramp-test-v0 "*"dist/-x.pqsig"* ]]' _ "$(calls)"
    check "no gh call has the key in its environment" no_key_in_gh_env
    check "every signature verifies" verify_all
}

# 3. overwrite: true adds --clobber.
group_clobber() {
    new_workspace clobber
    run_action INPUT_OVERWRITE=true > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "overwrite adds --clobber" bash -c '[[ "$1" == "release upload --repo '"$repo"' --clobber -- onramp-test-v0 "* ]]' _ "$(calls)"
}

# 4. A tag push with upload: auto and no release yet: release view only,
#    nothing uploaded, the signatures kept.
group_tag_no_release() {
    new_workspace tag-no-release
    run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 \
        STAND_IN_GH_NO_RELEASE=1 > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "only release view was called" test "$(calls)" = "release view --repo $repo -- v9.9 env PQVCS_SIGNING_KEY=unset INPUT_KEY=unset"
    check "the notice gives the command for later" grep -q 'no release for tag v9.9 yet' "$log"
    check "the signatures are kept" test -f "$ws/dist/random.bin.pqsig"
    check "the kept signatures verify with the pushed tag" "$bin" verify --key "$key_id" --tag v9.9 -- "$ws/dist/random.bin"
}

# 5. A tag push with upload: auto and a release: view, then upload.
group_tag_release() {
    new_workspace tag-release
    run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "release view, then release upload" test "$(calls | cut -d' ' -f1-2 | tr '\n' ' ')" = "release view release upload "
}

# 6. A release event with upload: auto takes the event's tag and uploads.
group_release_event() {
    new_workspace release-event
    run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_EVENT_NAME=release RELEASE_TAG=v1.2.3 > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "a release event uploads to its tag" bash -c '[[ "$1" == "release upload --repo '"$repo"' -- v1.2.3 "* ]]' _ "$(calls)"
}

# 7. upload: auto on a branch push, and upload: none, run no gh.
group_no_gh() {
    new_workspace auto-branch
    run_action INPUT_UPLOAD=auto > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "auto on a branch push runs no gh" no_calls
    new_workspace none
    run_action INPUT_UPLOAD=none > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "upload: none runs no gh" no_calls
    # A manual run (workflow_dispatch) on a tag ref is not a tag push.
    new_workspace dispatch-tag
    run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_TYPE=tag \
        GITHUB_REF_NAME=v9.9 > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "auto on a manual run on a tag runs no gh" no_calls
    check "auto on a manual run on a tag keeps the signatures" test -f "$ws/dist/random.bin.pqsig"
}

# 8. An output directory.
group_out_dir() {
    new_workspace out-dir
    run_action INPUT_UPLOAD=none INPUT_OUTPUT_DIR=sigs INPUT_FILES='dist/random.bin' > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "output-dir holds the signature" test -f "$ws/sigs/random.bin.pqsig"
}

group_duplicate_globs() {
    new_workspace duplicate-globs
    echo "zip" > "$ws/dist/app.zip"
    run_action INPUT_UPLOAD=none INPUT_FILES=$'dist/*\n./dist/*.zip\ndist//*.zip\n' > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "equivalent glob spellings sign one file once" test "$(output_lines signatures | grep 'app\.zip\.pqsig')" = "dist/app.zip.pqsig"
    check "equivalent glob spellings keep verifiable signatures" verify_all
}

group_hash_mark() {
    new_workspace hash-mark
    echo "hash" > "$ws/dist/app#1.zip"
    run_action INPUT_FILES='dist/app#1.zip' INPUT_OUTPUT_DIR='out#sigs' > "$log" 2>&1 || { cat "$log"; exit 1; }
    local expected
    expected="$(sha256_file "$ws/out#sigs/app#1.zip.pqsig")"
    check "the upload reads the # signature bytes" test "$(cat "$record.upload-sha256")" = "$expected"
    check "a # path uses an unambiguous path with the basename as label" bash -c '[[ "$1" == *"/app%231.zip.pqsig#app#1.zip.pqsig"* ]]' _ "$(calls)"
}

group_hash_asset_collision() {
    new_workspace hash-asset-collision
    echo "hash" > "$ws/dist/app#1.zip"
    echo "escaped" > "$ws/dist/app%231.zip"
    run_action INPUT_FILES=$'dist/app#1.zip\ndist/app%231.zip' > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "a # name and its escaped twin upload as distinct assets" unique_uploaded_assets 2
}

group_deferred_hash_upload() {
    new_workspace deferred-hash-upload
    echo "hash" > "$ws/dist/app#1.zip"
    run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 \
        INPUT_FILES='dist/app#1.zip' STAND_IN_GH_NO_RELEASE=1 > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "the deferred upload notice has no RUNNER_TEMP path" deferred_notice_has_no_runner_temp
    check "the deferred upload notice reminds about job end and upload-artifact" grep -q 'runner files disappear after the job ends.*actions/upload-artifact' "$log"
    check "the deferred upload command works after the step exits" run_deferred_upload_notice
}

group_deferred_duplicate_basename() {
    new_workspace deferred-duplicate-basename
    mkdir -p "$ws/dist/a" "$ws/dist/b"
    echo "a" > "$ws/dist/a/app.zip"
    echo "b" > "$ws/dist/b/app.zip"
    run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 \
        INPUT_FILES=$'dist/a/app.zip\ndist/b/app.zip' STAND_IN_GH_NO_RELEASE=1 > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "deferred duplicate basenames notice has no RUNNER_TEMP path" deferred_notice_has_no_runner_temp
    check "deferred duplicate basenames upload command works from workspace" run_deferred_upload_notice
}

group_deferred_hash_outdir() {
    new_workspace deferred-hash-outdir
    echo "hash" > "$ws/dist/app#1.zip"
    run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 \
        INPUT_FILES='dist/app#1.zip' INPUT_OUTPUT_DIR='out#sigs' STAND_IN_GH_NO_RELEASE=1 > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "deferred # output-dir notice has no RUNNER_TEMP path" deferred_notice_has_no_runner_temp
    check "deferred # output-dir upload command works from workspace" run_deferred_upload_notice
}

# 8a. Paths starting with '-': a file at the workspace root, so its
#     signature path is '-y.pqsig', and an output directory '-sigs'.
group_leading_dash() {
    new_workspace leading-dash
    echo "dash at the root" > "$ws/-y"
    run_action INPUT_UPLOAD=none INPUT_FILES='-y' > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "a root file named -y is signed and self-verified" test -f "$ws/-y.pqsig"
    run_action INPUT_UPLOAD=none INPUT_OUTPUT_DIR=-sigs INPUT_FILES='-y' > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "an output directory named -sigs works" test -f "$ws/-sigs/-y.pqsig"
}

# 9. Pre-flight validation (--validate-only) without PQVCS_SIGN_BIN.
group_validate_only() {
    local ro_ws="$tmp/ws-validate-only-ro"
    cp -a "$template_ws" "$ro_ws"

    use_readonly_workspace "$ro_ws" validate-only-ok
    run_validate_only > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "validate-only succeeds without PQVCS_SIGN_BIN" test ! -e "$ws/dist/random.bin.pqsig"
    check "validate-only runs no gh" no_calls

    use_readonly_workspace "$ro_ws" validate-only-bad-key
    if run_validate_only INPUT_KEY= > "$log" 2>&1; then echo "FAILED: validate-only empty key fails" >&2; exit 1; fi
    check "validate-only rejects empty key without PQVCS_SIGN_BIN" grep -q 'pqvcs-sign setup-ci' "$log"

    use_readonly_workspace "$ro_ws" validate-only-bad-hash
    if run_validate_only INPUT_HASH=sha256 > "$log" 2>&1; then echo "FAILED: validate-only invalid hash fails" >&2; exit 1; fi
    check "validate-only rejects invalid hash without PQVCS_SIGN_BIN" grep -q "hash must be sha384 or sha512, not 'sha256'" "$log"

    use_readonly_workspace "$ro_ws" validate-only-bad-upload
    if run_validate_only INPUT_UPLOAD=always > "$log" 2>&1; then echo "FAILED: validate-only invalid upload fails" >&2; exit 1; fi
    check "validate-only rejects invalid upload without PQVCS_SIGN_BIN" grep -q "upload must be auto, release or none, not 'always'" "$log"

    use_readonly_workspace "$ro_ws" validate-only-bad-overwrite
    if run_validate_only INPUT_OVERWRITE=yes > "$log" 2>&1; then echo "FAILED: validate-only invalid overwrite fails" >&2; exit 1; fi
    check "validate-only rejects invalid overwrite without PQVCS_SIGN_BIN" grep -q "overwrite must be true or false, not 'yes'" "$log"

    use_readonly_workspace "$ro_ws" validate-only-bad-dry-run
    if run_validate_only INPUT_DRY_RUN=yes > "$log" 2>&1; then echo "FAILED: validate-only invalid dry-run fails" >&2; exit 1; fi
    check "validate-only rejects invalid dry-run without PQVCS_SIGN_BIN" grep -q "dry-run must be true or false, not 'yes'" "$log"

    use_readonly_workspace "$ro_ws" validate-only-no-tag
    if run_validate_only INPUT_TAG= > "$log" 2>&1; then echo "FAILED: validate-only missing release tag fails" >&2; exit 1; fi
    check "validate-only rejects missing release tag without PQVCS_SIGN_BIN" grep -q 'upload is release but no release tag was found' "$log"

    use_readonly_workspace "$ro_ws" validate-only-unmatched
    if run_validate_only INPUT_FILES=$'dist/*\nnothing/*.zip' > "$log" 2>&1; then echo "FAILED: validate-only unmatched glob fails" >&2; exit 1; fi
    check "validate-only rejects unmatched glob without PQVCS_SIGN_BIN" grep -q "the pattern 'nothing/\*.zip' matches no regular file" "$log"

    use_readonly_workspace "$ro_ws" validate-only-key-trailing-lf
    run_validate_only INPUT_KEY="${key}"$'\n' > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "validate-only accepts key with single trailing LF" test ! -e "$ws/dist/random.bin.pqsig"

    use_readonly_workspace "$ro_ws" validate-only-key-trailing-crlf
    run_validate_only INPUT_KEY="${key}"$'\r\n' > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "validate-only accepts key with single trailing CRLF" test ! -e "$ws/dist/random.bin.pqsig"

    local bad_key_prefix="not-a-secret-key-secret-value-1234"
    use_readonly_workspace "$ro_ws" validate-only-bad-key-prefix
    if run_validate_only INPUT_KEY="$bad_key_prefix" > "$log" 2>&1; then echo "FAILED: validate-only key without prefix fails" >&2; exit 1; fi
    check "validate-only rejects key missing prefix" grep -q 'pqvcs-secret-key-v1:' "$log"
    check "validate-only missing-prefix error never leaks key text" bash -c '! grep -Fq -- "$1" "$2"' _ "$bad_key_prefix" "$log"

    local bad_key_upper="pqvcs-secret-key-v1:AABBCCDD"
    use_readonly_workspace "$ro_ws" validate-only-bad-key-upper
    if run_validate_only INPUT_KEY="$bad_key_upper" > "$log" 2>&1; then echo "FAILED: validate-only uppercase hex key fails" >&2; exit 1; fi
    check "validate-only rejects uppercase hex key" grep -q 'lowercase hexadecimal' "$log"
    check "validate-only uppercase-hex error never leaks key text" bash -c '! grep -Fq -- "$1" "$2"' _ "AABBCCDD" "$log"

    local bad_key_odd="pqvcs-secret-key-v1:aaaa0000a"
    use_readonly_workspace "$ro_ws" validate-only-bad-key-odd
    if run_validate_only INPUT_KEY="$bad_key_odd" > "$log" 2>&1; then echo "FAILED: validate-only odd-length hex key fails" >&2; exit 1; fi
    check "validate-only rejects odd-length hex key" grep -q 'even number of lowercase hexadecimal' "$log"
    check "validate-only odd-length error never leaks key text" bash -c '! grep -Fq -- "$1" "$2"' _ "aaaa0000a" "$log"

    use_readonly_workspace "$ro_ws" validate-only-bad-key-empty-hex
    if run_validate_only INPUT_KEY="pqvcs-secret-key-v1:" > "$log" 2>&1; then echo "FAILED: validate-only empty hex key fails" >&2; exit 1; fi
    check "validate-only rejects empty hex after prefix" grep -q 'lowercase hexadecimal' "$log"

    local bad_key_long="pqvcs-secret-key-v1:$(printf 'a%.0s' {1..430})"
    use_readonly_workspace "$ro_ws" validate-only-bad-key-long
    if run_validate_only INPUT_KEY="$bad_key_long" > "$log" 2>&1; then echo "FAILED: validate-only oversized hex key fails" >&2; exit 1; fi
    check "validate-only rejects hex key longer than 428 chars" grep -q 'up to 428 digits' "$log"
    check "validate-only oversized-key error never leaks key text" bash -c '! grep -Fq -- "$1" "$2"' _ "$bad_key_long" "$log"

    use_readonly_workspace "$ro_ws" validate-only-bad-key-double-lf
    if run_validate_only INPUT_KEY="${key}"$'\n\n' > "$log" 2>&1; then echo "FAILED: validate-only double-LF key fails" >&2; exit 1; fi
    check "validate-only rejects key with multiple trailing newlines" grep -q 'lowercase hexadecimal' "$log"
    check "validate-only double-LF error never leaks key text" bash -c '! grep -Fq -- "$1" "$2"' _ "$key" "$log"

    use_readonly_workspace "$ro_ws" validate-only-outdir-file
    if run_validate_only INPUT_OUTPUT_DIR="dist/random.bin" > "$log" 2>&1; then echo "FAILED: validate-only file output-dir fails" >&2; exit 1; fi
    check "validate-only rejects regular-file output-dir" grep -q "output-dir 'dist/random.bin' cannot be created because 'dist/random.bin' exists and is not a directory" "$log"

    use_readonly_workspace "$ro_ws" validate-only-outdir-parent-file
    if run_validate_only INPUT_OUTPUT_DIR="dist/random.bin/nested/sigs" > "$log" 2>&1; then echo "FAILED: validate-only parent-file output-dir fails" >&2; exit 1; fi
    check "validate-only rejects output-dir under regular file" grep -q "output-dir 'dist/random.bin/nested/sigs' cannot be created because 'dist/random.bin' exists and is not a directory" "$log"

    new_workspace validate-only-outdir-broken-symlink
    ln -s nonexistent-target "$ws/broken-out"
    if run_validate_only INPUT_OUTPUT_DIR="broken-out/sigs" > "$log" 2>&1; then echo "FAILED: validate-only broken-symlink output-dir fails" >&2; exit 1; fi
    check "validate-only rejects output-dir under broken symlink" grep -q "output-dir 'broken-out/sigs' cannot be created because 'broken-out' exists and is not a directory" "$log"

    use_readonly_workspace "$ro_ws" validate-only-outdir-new
    run_validate_only INPUT_OUTPUT_DIR="new-sigs/nested" > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "validate-only accepts non-existent output-dir without creating it" test ! -e "$ws/new-sigs"

    use_readonly_workspace "$ro_ws" validate-only-no-jq
    if run_validate_only PATH="$tmp/stand-in/bin" > "$log" 2>&1; then echo "FAILED: validate-only missing jq fails" >&2; exit 1; fi
    check "validate-only rejects missing jq on PATH" grep -q "required tool 'jq' is not executable on PATH" "$log"

    use_readonly_workspace "$ro_ws" validate-only-no-gh-release
    if run_validate_only PATH="$tmp/path-jq-only" > "$log" 2>&1; then echo "FAILED: validate-only missing gh fails for upload=release" >&2; exit 1; fi
    check "validate-only rejects missing gh for upload=release" grep -q "required tool 'gh' is not executable on PATH" "$log"

    use_readonly_workspace "$ro_ws" validate-only-no-gh-check
    if run_validate_only INPUT_UPLOAD=auto INPUT_TAG= GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 PATH="$tmp/path-jq-only" > "$log" 2>&1; then echo "FAILED: validate-only missing gh fails for tag push auto" >&2; exit 1; fi
    check "validate-only rejects missing gh for tag push upload=auto" grep -q "required tool 'gh' is not executable on PATH" "$log"

    use_readonly_workspace "$ro_ws" validate-only-empty-token
    if run_validate_only GH_TOKEN= > "$log" 2>&1; then echo "FAILED: validate-only empty GH_TOKEN fails" >&2; exit 1; fi
    check "validate-only rejects empty GH_TOKEN for upload=release" grep -q 'GH_TOKEN is empty' "$log"

    use_readonly_workspace "$ro_ws" validate-only-empty-token-check
    if run_validate_only INPUT_UPLOAD=auto INPUT_TAG= GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 GH_TOKEN= > "$log" 2>&1; then echo "FAILED: validate-only empty GH_TOKEN fails for tag push auto" >&2; exit 1; fi
    check "validate-only rejects empty GH_TOKEN for tag push upload=auto" grep -q 'GH_TOKEN is empty' "$log"

    use_readonly_workspace "$ro_ws" validate-only-empty-repo
    if run_validate_only GITHUB_REPOSITORY= > "$log" 2>&1; then echo "FAILED: validate-only empty GITHUB_REPOSITORY fails" >&2; exit 1; fi
    check "validate-only rejects empty GITHUB_REPOSITORY for upload=release" grep -q 'GITHUB_REPOSITORY is empty' "$log"

    use_readonly_workspace "$ro_ws" validate-only-upload-none-skips-upload-prereqs
    run_validate_only INPUT_UPLOAD=none PATH="$tmp/path-jq-only" GH_TOKEN= GITHUB_REPOSITORY= > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "validate-only with upload=none succeeds without gh, GH_TOKEN, or GITHUB_REPOSITORY" test ! -e "$ws/dist/random.bin.pqsig"

    use_readonly_workspace "$ro_ws" validate-only-dry-run-skips-upload-prereqs
    run_validate_only INPUT_DRY_RUN=true PATH="$tmp/path-jq-only" GH_TOKEN= GITHUB_REPOSITORY= > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "validate-only with dry-run=true succeeds without gh, GH_TOKEN, or GITHUB_REPOSITORY" test ! -e "$ws/dist/random.bin.pqsig"

    new_workspace validate-only-verify-proof-jq
    : > "$ws/sample.ocp"
    mkdir -p "$ws/signers"
    env -u ORD_BIN PATH="$tmp/path-jq-only" GITHUB_WORKSPACE="$ws" INPUT_FILES='sample.ocp' INPUT_TRUST_ANCHORS='signers' \
        "$bash_bin" "$root/actions/verify-proof/run.sh" --validate-only > "$log" 2>&1 || { cat "$log"; exit 1; }
    check "verify-proof validate-only succeeds when jq is on PATH" test -f "$ws/sample.ocp"

    if env -u ORD_BIN PATH="$tmp/stand-in/bin" GITHUB_WORKSPACE="$ws" INPUT_FILES='sample.ocp' INPUT_TRUST_ANCHORS='signers' \
        "$bash_bin" "$root/actions/verify-proof/run.sh" --validate-only > "$log" 2>&1; then
        echo "FAILED: verify-proof validate-only missing jq fails" >&2
        exit 1
    fi
    check "verify-proof validate-only rejects missing jq on PATH" grep -q "required tool 'jq' is not executable on PATH" "$log"
}

# 10. Failures.
group_failures() {
    new_workspace empty-key
    if run_action INPUT_KEY= > "$log" 2>&1; then echo "FAILED: an empty key fails" >&2; exit 1; fi
    check "an empty key names setup-ci" grep -q 'pqvcs-sign setup-ci' "$log"
    check "an empty key signs nothing" test ! -e "$ws/dist/random.bin.pqsig"

    new_workspace unmatched
    if run_action INPUT_FILES=$'dist/*\nnothing/*.zip' > "$log" 2>&1; then echo "FAILED: an unmatched pattern fails" >&2; exit 1; fi
    check "an unmatched pattern is named" grep -q "the pattern 'nothing/\*.zip' matches no regular file" "$log"
    check "an unmatched pattern signs nothing" test ! -e "$ws/dist/random.bin.pqsig"

    new_workspace no-tag
    if run_action INPUT_TAG= > "$log" 2>&1; then echo "FAILED: upload: release without a tag fails" >&2; exit 1; fi
    check "upload: release without a tag fails before signing" test ! -e "$ws/dist/random.bin.pqsig"

    new_workspace upload-fails
    if run_action STAND_IN_GH_FAIL="release upload" > "$log" 2>&1; then echo "FAILED: a failed upload fails" >&2; exit 1; fi
    check "a failed upload names the tag and the fix" grep -q 'could not attach signatures to release onramp-test-v0: create the release before this step, or use upload: none' "$log"
}

# 11. A changed file and an unpinned Key_ID are rejected (exit 1).
group_tamper() {
    new_workspace tamper
    run_action INPUT_UPLOAD=none > "$log" 2>&1 || { cat "$log"; exit 1; }
    "$bin" keygen --profile "$profile" --out "$tmp/other-key" > "$tmp/other.out"
    local other_id unpinned changed
    other_id="$(awk '/^Created CI signing key/ { print $5 }' "$tmp/other.out")"
    set +e
    "$bin" verify --key "$other_id" -- "$ws/dist/random.bin" 2> /dev/null
    unpinned=$?
    echo "changed" >> "$ws/dist/random.bin"
    "$bin" verify --key "$key_id" -- "$ws/dist/random.bin" 2> /dev/null
    changed=$?
    set -e
    check "an unpinned Key_ID exits 1" test "$unpinned" = 1
    check "a changed file exits 1" test "$changed" = 1
}

# 12. Keyless GitHub OIDC mode: ephemeral keypair, mock OIDC server issuing
#     real RS256 JWT + offline JWKS snapshot, attestation generation, and
#     offline `pqvcs-sign verify --oidc-repo`.
group_oidc_keyless() {
    if ! command -v python3 >/dev/null 2>&1; then
        echo "ok: keyless OIDC test skipped (python3 cryptography unavailable)"
        passed=$((passed + 1))
        return 0
    fi
    local oidc_dir="$tmp/oidc-mock"
    mkdir -p "$oidc_dir"
    local port_file="$oidc_dir/port"
    local jwks_file="$oidc_dir/jwks.json"
    local server_log="$oidc_dir/server.log"

    python3 - "$port_file" "$jwks_file" "$repo" > "$server_log" 2>&1 <<'PYEOF' &
import base64, http.server, json, os, sys, time, urllib.parse
try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes
except ImportError:
    sys.exit(42)

port_file, jwks_file, repo = sys.argv[1], sys.argv[2], sys.argv[3]
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub_nums = priv.public_key().public_numbers()

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

def int_bytes(n: int) -> bytes:
    return n.to_bytes((n.bit_length() + 7) // 8, "big")

jwks = {
    "keys": [{
        "kty": "RSA",
        "kid": "mock-gh-oidc-1",
        "alg": "RS256",
        "use": "sig",
        "n": b64u(int_bytes(pub_nums.n)),
        "e": b64u(int_bytes(pub_nums.e)),
    }]
}
with open(jwks_file, "w") as f:
    json.dump(jwks, f)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer mock-oidc-bearer-secret":
            self.send_response(401)
            self.end_headers()
            return
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        aud = qs.get("audience", [""])[0]
        now = int(time.time())
        header = {"alg": "RS256", "kid": "mock-gh-oidc-1", "typ": "JWT"}
        payload = {
            "iss": "https://token.actions.githubusercontent.com",
            "sub": f"repo:{repo}:ref:refs/heads/main",
            "aud": aud,
            "repository": repo,
            "workflow": "Release",
            "sha": "0123456789abcdef0123456789abcdef01234567",
            "ref": "refs/heads/main",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
        }
        signing_input = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(payload, separators=(',', ':')).encode())}".encode("ascii")
        sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        jwt = f"{signing_input.decode('ascii')}.{b64u(sig)}"
        body = json.dumps({"value": jwt}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port_tmp = f"{port_file}.tmp"
with open(port_tmp, "w") as f:
    f.write(str(srv.server_address[1]))
os.replace(port_tmp, port_file)
srv.handle_request()
PYEOF
    local server_pid=$!
    new_workspace oidc-keyless
    local waited=0
    while [ ! -s "$port_file" ] && [ "$waited" -lt 500 ]; do
        if ! kill -0 "$server_pid" 2>/dev/null; then
            break
        fi
        sleep 0.01
        waited=$((waited + 1))
    done
    if [ ! -s "$port_file" ]; then
        local server_rc=0
        if ! kill -0 "$server_pid" 2>/dev/null; then
            wait "$server_pid" || server_rc=$?
            if [ "$server_rc" -eq 42 ]; then
                echo "ok: keyless OIDC test skipped (python3 cryptography unavailable)"
                passed=$((passed + 1))
                return 0
            fi
        else
            kill "$server_pid" 2>/dev/null || true
            wait "$server_pid" 2>/dev/null || true
        fi
        cat "$server_log" >&2 || true
        echo "FAILED: mock OIDC server did not start" >&2
        exit 1
    fi
    local port
    port="$(cat "$port_file")"

    run_action \
        INPUT_KEY= \
        INPUT_PROFILE="$profile" \
        INPUT_UPLOAD=none \
        ACTIONS_ID_TOKEN_REQUEST_URL="http://127.0.0.1:${port}/token?api-version=2.0" \
        ACTIONS_ID_TOKEN_REQUEST_TOKEN="mock-oidc-bearer-secret" \
        PQVCS_OIDC_JWKS_FILE="$jwks_file" \
        > "$log" 2>&1 || { cat "$log"; kill "$server_pid" 2>/dev/null || true; exit 1; }
    wait "$server_pid" 2>/dev/null || true

    check "keyless OIDC writes attestation files" test -f "$ws/dist/random.bin.pqsig.oidc.json"
    check "keyless OIDC emits attestations output" test "$(output_lines attestations | wc -l | tr -d '[:space:]')" = 4
    check "keyless OIDC passes offline verify --oidc-repo" \
        "$bin" verify --quiet --oidc-repo "$repo" --oidc-jwks "$jwks_file" -- "$ws/dist/random.bin"
    check "keyless OIDC rejects wrong --oidc-repo" bash -c '
        ! "$1" verify --quiet --oidc-repo "other/repo" --oidc-jwks "$2" -- "$3" 2>/dev/null
    ' _ "$bin" "$jwks_file" "$ws/dist/random.bin"
}

# 13. Prebuilt release binary downloader (actions/sign/fetch-binary.sh):
#     verifies SHA-384 on hit, fails closed on mismatch, and falls back when unset.
group_prebuilt_binary() {
    local ptmp="$tmp/prebuilt-test"
    mkdir -p "$ptmp/runner-temp" "$ptmp/out"
    local sha
    if command -v sha384sum >/dev/null 2>&1; then
        sha="$(sha384sum -- "$bin" | awk '{print tolower($1)}')"
    else
        sha="$(shasum -a 384 -- "$bin" | awk '{print tolower($1)}')"
    fi

    # Fallback when no pinned binary is configured.
    : > "$ptmp/out/fallback.out"
    env -u INPUT_BINARY_VERSION -u INPUT_BINARY_SHA384 -u INPUT_BINARY_URL \
        RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$ptmp/runner-temp" \
        GITHUB_OUTPUT="$ptmp/out/fallback.out" \
        "$bash_bin" "$root/actions/sign/fetch-binary.sh" > "$ptmp/out/fallback.log" 2>&1
    check "fetch-binary falls back when unconfigured" grep -q '^prebuilt-hit=false$' "$ptmp/out/fallback.out"

    # Verified hit using local file:// URL and matching SHA-384.
    : > "$ptmp/out/hit.out"
    env RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$ptmp/runner-temp" \
        GITHUB_OUTPUT="$ptmp/out/hit.out" \
        INPUT_BINARY_VERSION="v0.1.0" \
        INPUT_BINARY_SHA384="$sha" \
        INPUT_BINARY_URL="file://${bin}" \
        "$bash_bin" "$root/actions/sign/fetch-binary.sh" > "$ptmp/out/hit.log" 2>&1
    check "fetch-binary succeeds on matching SHA-384" grep -q '^prebuilt-hit=true$' "$ptmp/out/hit.out"
    check "fetch-binary logs verified SHA-384 digest" grep -q "sha384:${sha}" "$ptmp/out/hit.log"
    check "fetch-binary installs executable binary" test -x "$ptmp/runner-temp/pqvcs-sign-target/release/pqvcs-sign"

    # Mismatched SHA-384 fails closed.
    local bad_sha
    bad_sha="$(printf '0%.0s' {1..96})"
    if env RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$ptmp/runner-temp" \
        GITHUB_OUTPUT="$ptmp/out/bad.out" \
        INPUT_BINARY_VERSION="v0.1.0" \
        INPUT_BINARY_SHA384="$bad_sha" \
        INPUT_BINARY_URL="file://${bin}" \
        "$bash_bin" "$root/actions/sign/fetch-binary.sh" > "$ptmp/out/bad.log" 2>&1; then
        echo "FAILED: fetch-binary should fail closed on SHA-384 mismatch" >&2
        exit 1
    fi
    check "fetch-binary fails closed on SHA-384 mismatch" grep -q 'SHA-384 mismatch' "$ptmp/out/bad.log"
}

jobs="${ONRAMP_TEST_JOBS:-4}"
case "$jobs" in
    '' | *[!0-9]* | 0)
        echo "ONRAMP_TEST_JOBS must be a positive integer, not '$jobs'" >&2
        exit 2
        ;;
esac

# Longest-processing-time order so slow groups start first across workers.
groups=(
    group_validate_only
    group_oidc_keyless
    group_prebuilt_binary
    group_no_gh
    group_failures
    group_tamper
    group_leading_dash
    group_deferred_hash_upload
    group_deferred_duplicate_basename
    group_deferred_hash_outdir
    group_dry_run
    group_upload
    group_clobber
    group_tag_no_release
    group_tag_release
    group_release_event
    group_out_dir
    group_duplicate_globs
    group_hash_mark
    group_hash_asset_collision
)

declare -A pid_to_idx=()
group_rc=()
reap_one() {
    local done_pid="" rc=0 idx
    if (( BASH_VERSINFO[0] > 5 || (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1) )); then
        wait -n -p done_pid || rc=$?
    else
        for done_pid in "${!pid_to_idx[@]}"; do
            break
        done
        wait "$done_pid" || rc=$?
    fi
    idx="${pid_to_idx[$done_pid]}"
    group_rc[idx]="$rc"
    unset 'pid_to_idx[$done_pid]'
}

run_group_worker() {
    local group="$1" idx="$2"
    passed=0
    "$group"
    printf '%d\n' "$passed" > "$tmp/group-$idx.passed"
}

running=0
for i in "${!groups[@]}"; do
    run_group_worker "${groups[$i]}" "$i" > "$tmp/group-$i.out" 2>&1 &
    pid_to_idx[$!]=$i
    running=$((running + 1))
    if [ "$running" -ge "$jobs" ]; then
        reap_one
        running=$((running - 1))
    fi
done
while [ "$running" -gt 0 ]; do
    reap_one
    running=$((running - 1))
done

failed=0
for i in "${!groups[@]}"; do
    cat "$tmp/group-$i.out"
    if [ "${group_rc[$i]}" -ne 0 ]; then
        failed=1
    elif [ -f "$tmp/group-$i.passed" ]; then
        read -r group_passed < "$tmp/group-$i.passed"
        passed=$((passed + group_passed))
    else
        failed=1
    fi
done
if [ "$failed" -ne 0 ]; then
    exit 1
fi

# The key never reached a file other than the throwaway key file.
check "the key is in no recorded gh input" bash -c '! grep -rqF -- "$1" "$2"/record-* "$2"/deferred-record-* 2>/dev/null' _ "$key" "$tmp"

echo "onramp-action-test ($profile profile): all $passed checks passed"
