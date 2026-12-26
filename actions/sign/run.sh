#!/usr/bin/env bash
# The Sign_Action's main step (signing on-ramp, Requirement 12; design.md,
# "GitHub Action", step 4). It reads only environment variables, so
# scripts/onramp-action-test.sh can run it on any Linux machine:
#
#   PQVCS_SIGN_BIN     the pqvcs-sign binary
#   INPUT_KEY          the Secret_Key_Text
#   INPUT_FILES        glob patterns, one per line, relative to GITHUB_WORKSPACE
#   INPUT_HASH         sha384 | sha512
#   INPUT_TAG          release tag, or empty
#   INPUT_UPLOAD       auto | release | none
#   INPUT_OVERWRITE    true | false
#   INPUT_DRY_RUN      true | false
#   INPUT_OUTPUT_DIR   where .pqsig files go, or empty for next to each file
#   RELEASE_TAG        github.event.release.tag_name, on a release event
#   GH_TOKEN           for gh
#   GITHUB_*           the run context
#
# The key is copied to an unexported variable and INPUT_KEY is unset, so no
# child inherits it. It is passed only to `pqvcs-sign sign`, and every gh call
# runs with it removed from the environment (Requirement 12.7). The only gh
# subcommands used are `release view` and `release upload` (Requirement 12.15).
set -euo pipefail

key="${INPUT_KEY-}"
oidc_req_url="${ACTIONS_ID_TOKEN_REQUEST_URL-}"
oidc_req_token="${ACTIONS_ID_TOKEN_REQUEST_TOKEN-}"
unset INPUT_KEY PQVCS_SIGNING_KEY ACTIONS_ID_TOKEN_REQUEST_TOKEN PQVCS_OIDC_TOKEN

fail() {
    echo "::error::$*" >&2
    exit 1
}

validate_only=false
case "${1-}" in
"") ;;
--validate-only)
    [ "$#" -eq 1 ] || fail "unexpected arguments: $*"
    validate_only=true
    ;;
*)
    fail "unknown option: $1"
    ;;
esac

auth_mode=static
if [ -z "$key" ]; then
    if [ -n "$oidc_req_url" ]; then
        auth_mode=oidc
        if [ "$validate_only" = false ] && [ -z "$oidc_req_token" ]; then
            fail "ACTIONS_ID_TOKEN_REQUEST_URL is set without ACTIONS_ID_TOKEN_REQUEST_TOKEN: grant \`permissions: id-token: write\` in the workflow"
        fi
    else
        fail "the key input is empty and ACTIONS_ID_TOKEN_REQUEST_URL is unset: run \`pqvcs-sign setup-ci --repo <owner/name>\` and pass secrets.PQVCS_SIGNING_KEY, or grant \`permissions: id-token: write\` for keyless OIDC signing"
    fi
fi

if [ "$auth_mode" = static ]; then
    # Validate Secret_Key_Text structural format (crates/pqvcs-kernel/src/crypto/secret.rs):
    # fixed prefix, optional single trailing \r\n or \n, and a non-empty even number
    # of lowercase ASCII hex digits up to 428 characters (MAX_ENCODED_LEN=214 bytes).
    key_prefix="pqvcs-secret-key-v1:"
    case "$key" in
    "$key_prefix"*)
        key_rest="${key#"$key_prefix"}"
        ;;
    *)
        fail "the key input is malformed: expected prefix '$key_prefix' followed by lowercase hex (run \`pqvcs-sign setup-ci --repo <owner/name>\`)"
        ;;
    esac
    if [[ "$key_rest" == *$'\r\n' ]]; then
        key_digits="${key_rest%$'\r\n'}"
    elif [[ "$key_rest" == *$'\n' ]]; then
        key_digits="${key_rest%$'\n'}"
    else
        key_digits="$key_rest"
    fi
    case "$key_digits" in
    '' | *[!0123456789abcdef]*)
        unset key_rest key_digits
        fail "the key input is malformed: expected a non-empty even number of lowercase hexadecimal characters up to 428 digits after '$key_prefix'"
        ;;
    esac
    if [ "${#key_digits}" -gt 428 ] || [ $((${#key_digits} % 2)) -ne 0 ]; then
        unset key_rest key_digits
        fail "the key input is malformed: expected a non-empty even number of lowercase hexadecimal characters up to 428 digits after '$key_prefix'"
    fi
    unset key_rest key_digits
fi

profile="${INPUT_PROFILE:-default}"
hash="${INPUT_HASH:-sha384}"
upload="${INPUT_UPLOAD:-auto}"
overwrite="${INPUT_OVERWRITE:-false}"
dry_run="${INPUT_DRY_RUN:-false}"
cache_mode="${INPUT_CACHE:-false}"
build_from_source="${INPUT_BUILD_FROM_SOURCE:-false}"
verify_attestation="${INPUT_VERIFY_ATTESTATION:-true}"
out_dir="${INPUT_OUTPUT_DIR-}"
timestamp_url="${INPUT_TIMESTAMP_URL-}"
case "$profile" in default | strict) ;; *) fail "profile must be default or strict, not '$profile'" ;; esac
case "$hash" in sha384 | sha512) ;; *) fail "hash must be sha384 or sha512, not '$hash'" ;; esac
case "$upload" in auto | release | none) ;; *) fail "upload must be auto, release or none, not '$upload'" ;; esac
case "$overwrite" in true | false) ;; *) fail "overwrite must be true or false, not '$overwrite'" ;; esac
case "$dry_run" in true | false) ;; *) fail "dry-run must be true or false, not '$dry_run'" ;; esac
case "$cache_mode" in true | false) ;; *) fail "cache must be true or false, not '$cache_mode'" ;; esac
case "$build_from_source" in true | false) ;; *) fail "build-from-source must be true or false, not '$build_from_source'" ;; esac
case "$verify_attestation" in true | false) ;; *) fail "verify-attestation must be true or false, not '$verify_attestation'" ;; esac

# Every gh call: no signing key or OIDC bearer token in its environment.
run_gh() {
    env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u PQVCS_OIDC_TOKEN gh "$@"
}

# The tag (Requirement 12.11): the input, else the release event's tag, else
# a pushed tag.
event="${GITHUB_EVENT_NAME-}"
tag="${INPUT_TAG-}"
if [ -z "$tag" ] && [ "$event" = release ]; then
    tag="${RELEASE_TAG-}"
fi
if [ -z "$tag" ] && [ "${GITHUB_REF_TYPE-}" = tag ]; then
    tag="${GITHUB_REF_NAME-}"
fi

# Whether to attach (Requirements 12.10, 12.12): yes, no, or check (a tag
# push with upload: auto, where the release may not exist yet).
case "$upload" in
none) attach=no ;;
release)
    [ -n "$tag" ] || fail "upload is release but no release tag was found: set the tag input, or run on a release event or a tag push"
    attach=yes
    ;;
auto)
    if [ "$event" = release ] && [ -n "$tag" ]; then
        attach=yes
    # Only a real tag push: a manual run on a tag ref keeps the files.
    elif [ "$event" = push ] && [ "${GITHUB_REF_TYPE-}" = tag ] && [ -n "$tag" ]; then
        attach=check
    else
        attach=no
    fi
    ;;
esac

# Expand the patterns (Requirement 12.6): regular files only, no duplicates,
# and a failure naming any pattern that matches none.
cd "${GITHUB_WORKSPACE:-.}"
shopt -s nullglob globstar
files=()
declare -A seen=()
declare -A parent_cache=()
while IFS= read -r pattern || [ -n "$pattern" ]; do
    pattern="${pattern#"${pattern%%[![:space:]]*}"}"
    pattern="${pattern%"${pattern##*[![:space:]]}"}"
    [ -n "$pattern" ] || continue
    matched=0
    # With IFS empty the pattern is globbed but never split at spaces.
    IFS=
    # shellcheck disable=SC2206
    expanded=($pattern)
    unset IFS
    for f in "${expanded[@]}"; do
        if [ -f "$f" ]; then
            matched=1
            if [[ "$f" == */* ]]; then
                parent="${f%/*}"
                [ -n "$parent" ] || parent="/"
                base="${f##*/}"
            else
                parent="."
                base="$f"
            fi
            if [ -z "${parent_cache[$parent]+x}" ]; then
                parent_cache[$parent]="$(cd -P -- "$parent" && pwd -P)"
            fi
            canonical_parent="${parent_cache[$parent]}"
            dedupe_key="${canonical_parent%/}/$base"
            if [ -z "${seen[$dedupe_key]+x}" ]; then
                seen[$dedupe_key]=1
                files+=("$f")
            fi
        fi
    done
    [ "$matched" = 1 ] || fail "the pattern '$pattern' matches no regular file"
done <<< "${INPUT_FILES-}"
[ "${#files[@]}" -gt 0 ] || fail "the files input is empty"

if [ -n "$out_dir" ]; then
    check_path="$out_dir"
    while [[ "$check_path" == */ && "$check_path" != "/" ]]; do
        check_path="${check_path%/}"
    done
    while true; do
        if [ -d "$check_path" ]; then
            break
        fi
        if [ -e "$check_path" ] || [ -L "$check_path" ]; then
            fail "output-dir '$out_dir' cannot be created because '$check_path' exists and is not a directory"
        fi
        if [[ "$check_path" != */* ]]; then
            break
        fi
        parent="${check_path%/*}"
        [ -n "$parent" ] || parent="/"
        if [ "$parent" = "$check_path" ]; then
            break
        fi
        check_path="$parent"
        while [[ "$check_path" == */ && "$check_path" != "/" ]]; do
            check_path="${check_path%/}"
        done
    done
fi

command -v jq >/dev/null 2>&1 || fail "required tool 'jq' is not executable on PATH: install jq before running this action"

if [ "$dry_run" = false ] && [ "$attach" != no ]; then
    command -v gh >/dev/null 2>&1 || fail "required tool 'gh' is not executable on PATH: install GitHub CLI (gh), or set upload: none or dry-run: true"
    [ -n "${GITHUB_REPOSITORY-}" ] || fail "GITHUB_REPOSITORY is empty: release uploads require GITHUB_REPOSITORY, or set upload: none or dry-run: true"
    [ -n "${GH_TOKEN-}" ] || fail "GH_TOKEN is empty: pass a non-empty token input (such as \${{ github.token }}) for release uploads, or set upload: none or dry-run: true"
fi

if [ "$validate_only" = true ]; then
    unset key oidc_req_token
    exit 0
fi

bin="${PQVCS_SIGN_BIN:?PQVCS_SIGN_BIN is not set}"

oidc_tmp=
upload_stage=
keep_upload_stage=false
cleanup_all() {
    if [ -n "$oidc_tmp" ]; then
        rm -rf -- "$oidc_tmp"
    fi
    if [ -n "$upload_stage" ] && [ "$keep_upload_stage" != true ]; then
        rm -rf -- "$upload_stage"
    fi
}
trap cleanup_all EXIT

ephemeral_key_file=
oidc_jwt=
timestamp_file=
if [ "$auth_mode" = oidc ]; then
    oidc_tmp="$(mktemp -d "${RUNNER_TEMP:-/tmp}/pqvcs-sign-oidc.XXXXXX")" || fail "could not create OIDC temp directory"
    chmod -- 700 "$oidc_tmp"
    ephemeral_key_file="$oidc_tmp/ephemeral.key"
    keygen_json="$("$bin" keygen --json --profile "$profile" --out "$ephemeral_key_file")" || fail "ephemeral key generation failed"
    ephemeral_key_id="$(printf '%s\n' "$keygen_json" | jq -r '.data.key_id // empty')"
    [ -n "$ephemeral_key_id" ] || fail "could not read ephemeral Key_ID"

    case "$oidc_req_url" in
        *\?*) audience_sep="&" ;;
        *) audience_sep="?" ;;
    esac
    token_url="${oidc_req_url}${audience_sep}audience=pqvcs-sign:${ephemeral_key_id}"
    # Pass the OIDC bearer token via curl --config on stdin so it never appears on argv.
    oidc_resp="$(
        curl -fsSL --config - <<EOF
url = "${token_url}"
header = "Authorization: Bearer ${oidc_req_token}"
header = "Accept: application/json"
EOF
    )" || fail "failed to request GitHub OIDC token"
    unset oidc_req_token
    oidc_jwt="$(printf '%s\n' "$oidc_resp" | jq -r '.value // empty')"
    unset oidc_resp
    [ -n "$oidc_jwt" ] || fail "GitHub OIDC endpoint returned no token value"

    if [ -n "$timestamp_url" ] && command -v openssl >/dev/null 2>&1; then
        tsq_file="$oidc_tmp/request.tsq"
        tsr_file="$oidc_tmp/response.tsr"
        printf '%s' "$ephemeral_key_id" | openssl ts -query -sha384 -cert -out "$tsq_file" >/dev/null 2>&1 || true
        if [ -s "$tsq_file" ] && curl -fsSL -H "Content-Type: application/timestamp-query" --data-binary "@$tsq_file" --output "$tsr_file" -- "$timestamp_url"; then
            timestamp_file="$tsr_file"
        fi
    fi
fi

# Sign with the run-context claims (Requirements 12.8, 12.20).
server="${GITHUB_SERVER_URL:-https://github.com}"
repo="${GITHUB_REPOSITORY-}"
args=(sign --json --hash "$hash")
if [ -n "$out_dir" ]; then
    mkdir -p -- "$out_dir"
    args+=("--out-dir=$out_dir")
fi
[ -n "$repo" ] && args+=(--repo "$server/$repo")
[ -n "${GITHUB_SHA-}" ] && args+=(--revision "$GITHUB_SHA")
[ -n "$tag" ] && args+=("--tag=$tag")
if [ -n "$repo" ] && [ -n "${GITHUB_RUN_ID-}" ]; then
    args+=(--run "$server/$repo/actions/runs/$GITHUB_RUN_ID/attempts/${GITHUB_RUN_ATTEMPT:-1}")
fi
if [ "$auth_mode" = oidc ]; then
    args+=("--key-file=$ephemeral_key_file")
    sign_json="$("$bin" "${args[@]}" -- "${files[@]}")" || fail "signing failed"
else
    sign_json="$(PQVCS_SIGNING_KEY="$key" "$bin" "${args[@]}" -- "${files[@]}")" || fail "signing failed"
    unset key
fi

# Parse key_id and signed file records in one jq invocation, then batch-verify
# every signature against the key's own Key_ID (Requirement 12.9).
key_id=
signed_files=()
sigs=()
digests=()
attestations=()
{
    IFS= read -r -d '' key_id || fail "could not read the signing Key_ID"
    [ -n "$key_id" ] || fail "could not read the signing Key_ID"
    while IFS= read -r -d '' f && IFS= read -r -d '' sig && IFS= read -r -d '' digest; do
        signed_files+=("$f")
        sigs+=("$sig")
        digests+=("$digest  $f")
    done
} < <(printf '%s\n' "$sign_json" | jq -rj '(.data.key_id // ""), "\u0000", (.data.files[]? | .file, "\u0000", .signature, "\u0000", .digest, "\u0000")')
[ "${#sigs[@]}" -eq "${#files[@]}" ] || fail "could not parse signing output"

if [ "$auth_mode" = oidc ]; then
    oidc_att="$oidc_tmp/attestation.oidc.json"
    att_args=(key attest-oidc --quiet --key-file "$ephemeral_key_file" --out "$oidc_att")
    [ -n "$timestamp_file" ] && att_args+=(--timestamp-token "$timestamp_file")
    PQVCS_OIDC_TOKEN="$oidc_jwt" "$bin" "${att_args[@]}" || fail "failed to create OIDC attestation"
    unset oidc_jwt
    rm -f -- "$ephemeral_key_file"
    for sig in "${sigs[@]}"; do
        att="${sig}.oidc.json"
        cp -- "$oidc_att" "$att" || fail "failed to write OIDC attestation for $sig"
        attestations+=("$att")
    done
fi

# --opt=value, so a value starting with '-' isn't read as an option.
verify=("$bin" verify --quiet --key "$key_id")
[ -n "$out_dir" ] && verify+=("--sig-dir=$out_dir")
[ -n "$tag" ] && verify+=("--tag=$tag")
"${verify[@]}" -- "${signed_files[@]}" || fail "signature verification failed"

if [ "$auth_mode" = oidc ] && [ -n "${PQVCS_OIDC_JWKS_FILE-}" ] && [ -f "${PQVCS_OIDC_JWKS_FILE}" ] && [ -n "$repo" ]; then
    oidc_verify=("$bin" verify --quiet --oidc-repo "$repo" --oidc-jwks "$PQVCS_OIDC_JWKS_FILE")
    [ -n "${OIDC_ISSUER-}" ] && oidc_verify+=("--oidc-issuer=$OIDC_ISSUER")
    [ -n "$out_dir" ] && oidc_verify+=("--sig-dir=$out_dir")
    [ -n "$tag" ] && oidc_verify+=("--tag=$tag")
    "${oidc_verify[@]}" -- "${signed_files[@]}" || fail "OIDC attestation verification failed"
fi

# Outputs, with random heredoc delimiters (Requirement 12.14).
if [ -n "${GITHUB_OUTPUT-}" ]; then
    rand_hex="$(od -An -N48 -tx1 /dev/urandom)"
    rand_hex="${rand_hex//[[:space:]]/}"
    [ "${#rand_hex}" -eq 96 ] || fail "could not generate output delimiters"
    d1="PQVCS_${rand_hex:0:32}"
    d2="PQVCS_${rand_hex:32:32}"
    d3="PQVCS_${rand_hex:64:32}"
    {
        echo "key-id=$key_id"
        printf 'signatures<<%s\n' "$d1"
        printf '%s\n' "${sigs[@]}"
        printf '%s\n' "$d1"
        printf 'digests<<%s\n' "$d2"
        printf '%s\n' "${digests[@]}"
        printf '%s\n' "$d2"
        printf 'attestations<<%s\n' "$d3"
        if [ "${#attestations[@]}" -gt 0 ]; then
            printf '%s\n' "${attestations[@]}"
        fi
        printf '%s\n' "$d3"
    } >> "$GITHUB_OUTPUT"
fi
echo "signed ${#files[@]} file(s) with key $key_id"

# Attach (Requirements 12.10, 12.13, 12.18, 12.19).
if [ "$attach" = no ]; then
    echo "not attaching: the signatures are next to their files or in the output directory"
    exit 0
fi

deferred=false
if [ "$dry_run" = false ] && [ "$attach" = check ]; then
    if ! run_gh release view --repo "$repo" -- "$tag" >/dev/null 2>&1; then
        deferred=true
    fi
fi

all_attach=("${sigs[@]}")
if [ "${#attestations[@]}" -gt 0 ]; then
    all_attach+=("${attestations[@]}")
fi

declare -A direct_asset_names=()
declare -A stage_signature=()
declare -A used_asset_names=()
for i in "${!all_attach[@]}"; do
    sig="${all_attach[$i]}"
    base="${sig##*/}"
    case $sig in
    *#*)
        stage_signature[$i]=1
        ;;
    *)
        if [ -z "${direct_asset_names[$base]+x}" ]; then
            direct_asset_names[$base]=1
            used_asset_names[$base]=1
            stage_signature[$i]=0
        else
            stage_signature[$i]=1
        fi
        ;;
    esac
done

stage_count=0
upload_files=()
asset_names=()
for i in "${!all_attach[@]}"; do
    sig="${all_attach[$i]}"
    base="${sig##*/}"
    if [ "${stage_signature[$i]}" = 0 ]; then
        upload_files+=("$sig")
        asset_names+=("$base")
        continue
    fi
    encoded_base="${base//%/%25}"
    encoded_base="${encoded_base//#/%23}"
    asset_name="$encoded_base"
    if [[ "$encoded_base" == *.pqsig.oidc.json ]]; then
        asset_stem="${encoded_base%.pqsig.oidc.json}"
        asset_ext=".pqsig.oidc.json"
    else
        asset_stem="${encoded_base%.pqsig}"
        asset_ext=".pqsig"
    fi
    suffix=2
    while [ -n "${used_asset_names[$asset_name]+x}" ]; do
        asset_name="${asset_stem}.pqvcs-${suffix}${asset_ext}"
        suffix=$((suffix + 1))
    done
    used_asset_names[$asset_name]=1
    if [ -z "$upload_stage" ]; then
        if [ "$deferred" = true ]; then
            stage_base=".pqvcs-sign-upload"
            if [ -n "$out_dir" ]; then
                case "$out_dir" in
                /* | *#* | .. | ../* | */.. | */../*) ;;
                *) stage_base="${out_dir%/}/.pqvcs-sign-upload" ;;
                esac
            fi
            mkdir -p -- "$stage_base" || fail "could not make a workspace upload directory"
            upload_stage="$(mktemp -d -- "$stage_base/run.XXXXXX")" || fail "could not make a workspace upload directory"
        else
            upload_stage="$(mktemp -d "${RUNNER_TEMP:-/tmp}/pqvcs-sign-upload.XXXXXX")" || fail "could not make a temporary upload directory"
        fi
    fi
    stage_count=$((stage_count + 1))
    stage_dir="$upload_stage/$stage_count"
    mkdir -- "$stage_dir" || fail "could not make a temporary upload directory"
    staged="$stage_dir/$asset_name"
    cp -- "$sig" "$staged" || fail "could not copy $sig into the temporary upload directory"
    upload_files+=("$staged#$base")
    asset_names+=("$asset_name")
done

declare -A final_asset_names=()
for asset_name in "${asset_names[@]}"; do
    if [ -n "${final_asset_names[$asset_name]+x}" ]; then
        fail "two signatures would upload as the release asset '$asset_name'"
    fi
    final_asset_names[$asset_name]=1
done

upload_cmd=(release upload --repo "$repo")
[ "$overwrite" = true ] && upload_cmd+=(--clobber)
upload_cmd+=(-- "$tag" "${upload_files[@]}")
shown="gh$(printf ' %q' "${upload_cmd[@]}")"

if [ "$dry_run" = true ]; then
    echo "dry run: would run: $shown"
    exit 0
fi
if [ "$deferred" = true ]; then
    keep_upload_stage=true
    echo "::notice::no release for tag $tag yet; signatures are in ${out_dir:-the directories of the signed files}; runner files disappear after the job ends, so run the command in a later step of this job or preserve the signatures with actions/upload-artifact before the job ends; attach them with: $shown"
    exit 0
fi
if ! gh_err="$(run_gh "${upload_cmd[@]}" 2>&1)"; then
    fail "could not attach signatures to release $tag: create the release before this step, or use upload: none. gh said: $gh_err"
fi
echo "attached ${#sigs[@]} signature(s) to release $tag"
