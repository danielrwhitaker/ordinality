# Signing release files with pqvcs-sign

`pqvcs-sign` signs release files and CI artifacts with post-quantum signatures, and checks them. Each signed file gets a small `.pqsig` file next to it. Someone who downloads the file checks it against the key ID the project publishes. There is no server and no account.

Two signature profiles are available:

| Profile | Signature | When to use it |
| --- | --- | --- |
| `default` | Composite ML-DSA-87 + ECDSA P-384 ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073)), `id-MLDSA87-ECDSA-P384-SHA512` | Most projects. It stays secure if either algorithm is broken. |
| `strict` | ML-DSA-87 only | Projects that want a post-quantum algorithm only. |

The byte formats are in [format.md](format.md). The GitHub Action is described in [actions/sign/README.md](../../actions/sign/README.md), with a copy-pasteable starter workflow in [examples/ci/sign-release.yml](../../examples/ci/sign-release.yml).

## Install

- **Preview binaries (Linux `x86_64`, Windows `x86_64`, and Apple Silicon macOS `aarch64-apple-darwin`):** Download the platform archive and `SHA256SUMS.txt` from the latest `v0.1.0-preview.N` GitHub Prerelease on [`Ordinality-Labs/ordinality/releases`](https://github.com/Ordinality-Labs/ordinality/releases), verify the archive checksum with `sha256sum -c SHA256SUMS.txt --ignore-missing` (or `shasum -a 256 -c SHA256SUMS.txt --ignore-missing` on macOS, or `Get-FileHash` on Windows), and extract `pqvcs-sign` and `ord`.
- **Evaluation container (GHCR):** Run `docker run --rm -it ghcr.io/ordinality-labs/ordinality:preview` (no repository clone or local Rust toolchain required).
- **From source:** `cargo install --locked --path crates/pqvcs-sign`.

Apple Silicon macOS (`aarch64-apple-darwin`) preview binaries are ad-hoc signed and not Apple Developer notarized. Intel macOS (`x86_64-apple-darwin`) is not supported natively; Intel macOS evaluators should use the Linux evaluation container.

## Day one in GitHub Actions

1. On your own computer, with [GitHub CLI](https://cli.github.com) signed in, run:

   ```
   pqvcs-sign setup-ci --repo owner/name
   ```

   This creates a CI signing key and saves it as the Actions secret `PQVCS_SIGNING_KEY` of that repository. The key goes to `gh` on standard input only. It is never shown on screen or written to disk. The command prints the key's Key_ID and a line for your README. If the secret already exists, it stops and changes nothing (see "Changing keys").

   Without `gh`, run `pqvcs-sign setup-ci --repo owner/name --print-secret` and paste the printed line into the repository's secret settings yourself. The line is a private key: don't save it anywhere else.

2. Put the printed line in your README or `SECURITY.md`, for example:

   > Release files are signed by key `<Key_ID>`. Check one with: `pqvcs-sign verify <file> --key <Key_ID>`

3. Add the Action after the step that builds your release files:

   ```yaml
   on:
     release:
       types: [published]
   permissions:
     contents: read
   jobs:
     sign:
       runs-on: ubuntu-latest
       permissions:
         contents: write          # needed to attach the .pqsig files
       steps:
         - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
         - run: make dist
         - uses: Ordinality-Labs/ordinality/actions/sign@5d62bb20f79e1684a0ba036e278839660cfcf725 # v0.1.0-preview.1
           with:
             files: dist/*
             key: ${{ secrets.PQVCS_SIGNING_KEY }}
   ```

   Every release then gets `<file>.pqsig` next to each file.

The `uses: Ordinality-Labs/ordinality/actions/sign@…` line works for other repositories because this repository is public.

**Immutable releases.** If your repository has GitHub's immutable releases turned on, assets can't be added after a release is published. Sign in the workflow that uploads assets to the draft release, before you publish it.

## Day one on a laptop

```
pqvcs-sign sign dist/app-1.0.tar.gz --tag v1.0
```

The first run creates a laptop key for you and prints its Key_ID once, with a note to publish it. Later runs use the same key. The tool writes `dist/app-1.0.tar.gz.pqsig`, prints the file's digest and the Key_ID, and prints the command that attaches the signature to the release:

```
gh release upload -- v1.0 dist/app-1.0.tar.gz.pqsig
```

Run that command, or upload the file by hand.

`pqvcs-sign key` shows the Key_ID and profile the tool would sign with.

**Where the laptop key lives.** In `$XDG_DATA_HOME/pqvcs-sign/signing-key`, or `~/.local/share/pqvcs-sign/signing-key` when `XDG_DATA_HOME` is unset, on Linux and macOS (Unix). In `%LOCALAPPDATA%\pqvcs-sign\signing-key` on Windows. Set `PQVCS_SIGN_KEY_DIR` to use another directory.

- On Linux and macOS (Unix), the directory is created with mode 0700 and the file with mode 0600. The tool refuses to use the key if either is readable or writable by anyone else, or is owned by a different user than your home directory.
- On Windows the file inherits the access rules of `%LOCALAPPDATA%` (normally you, SYSTEM and Administrators). The tool sets no access rules of its own there.
- The tool never replaces, renames or deletes the key file. If it is damaged, the tool says so and stops. If no release was ever signed with that key, delete the file and run again; otherwise restore it from a backup.
- A key's profile is fixed when the key is created. To sign with the other profile, make a key file with `pqvcs-sign keygen --out <file> --profile strict` and pass it with `--key-file <file>`.

## Day one in other CI systems

GitLab, Jenkins, a plain shell step: make a key once with `pqvcs-sign keygen --out ci-key`, store the file's one line in your CI system's secret store, delete the file, and pass the secret to the tool in the `PQVCS_SIGNING_KEY` environment variable:

```
PQVCS_SIGNING_KEY="$SECRET" pqvcs-sign sign -- dist/*
```

The tool chooses its key in this order: `--key-file`, then `PQVCS_SIGNING_KEY`, then the laptop key. If a source is given but empty or invalid, it stops; it never falls back to the next one. When the `CI` environment variable is set and no key is supplied, the tool refuses to make a laptop key, so a missing secret can't silently ship a release signed by a key nobody pinned.

## Day one for someone downloading

```
pqvcs-sign verify app-1.0.tar.gz --key <Key_ID>
```

Use the Key_ID the project publishes, never one you read from a `.pqsig` file. `pqvcs-sign inspect app-1.0.tar.gz.pqsig` shows what a signature file says, including the Key_ID it claims, without checking anything.

`verify` succeeds only if the file's bytes are exactly the signed ones, the signature is valid, and it was made by a key you pinned. On a single-file verification failure it prints `NOT VERIFIED:` and the reason on standard error; on a batch verification failure it prints `NOT VERIFIED <file>:` for each failed file followed by a summary line; on a setup error (such as an invalid `--key-file` or a missing or non-directory `--sig-dir`) it fails fast with `pqvcs-sign:` and the reason. `pqvcs-sign` exits with status `0` on success, `1` on runtime, setup, or verification failures, and `2` on CLI argument, flag-conflict, or usage errors.

- **Pin the digest and the Key_ID, not the `.pqsig` file.** Anyone can make a different valid `.pqsig` for the same signed statement, so the bytes of a signature file, or their hash, identify nothing. To lock a dependency to exact bytes, also pass the file's digest, as `sha384sum` prints it: `--digest sha384:<hex>`. A SHA-384 pin works even for a file signed with `--hash sha512`.
- **The file name is checked.** The signed name must equal the file's name. A genuine signature for `app-1.0.zip` therefore doesn't vouch for a file renamed to `app-2.0.zip`. If you renamed a file yourself, pass the signed name with `--name`.
- **The tag can be checked.** Pass `--tag v1.0` to require the signature to name that release tag. Use it, or the digest pin, to make sure a mirror didn't serve an older release as a newer one.
- **More than one key.** Pass `--key` once per Key_ID the project publishes. A project that signs in CI and on a laptop publishes two Key_IDs.

## Changing keys

A project changes its key by publishing a second Key_ID next to the first, signing new releases with the new key, and later removing the old Key_ID from its README.

For a CI key, `pqvcs-sign setup-ci --repo owner/name --replace` creates a new key and replaces the secret. Replacing the secret destroys the old key for good, and everyone who pinned the old Key_ID rejects new releases until they pin the new one. Without `--replace`, `setup-ci` refuses to touch an existing secret.

## CLI reference

### Exit codes

- `0`: success (including a clean exit if standard output is closed early, such as when piped to `head`).
- `1`: runtime, setup, or verification failure.
- `2`: CLI argument, flag-conflict, or usage error (reported by `clap` on standard error).

### Global flags and output modes

| Flag | Effect |
| --- | --- |
| `--json` | Global. Write one minified JSON envelope (`ordinality.sign.v1`) to standard output on success, or to standard error on runtime failures (exit `1`). Conflicts with `-q`/`--quiet` and `setup-ci --print-secret`. |
| `-q`, `--quiet` | Global. Suppress standard output on success. Conflicts with `--json` and `setup-ci --print-secret`. |
| `-V`, `--version` | Top-level only. Print the version, the build kind, and the composite algorithm ID. Cannot be combined with a subcommand. |
| `-h`, `--help` | Print help (`-h` for a summary, `--help` for full descriptions). |

### Subcommands and flags

All subcommands accept the global `--json` and `-q`/`--quiet` flags (except `setup-ci --print-secret`).

#### `pqvcs-sign sign [OPTIONS] <FILES>...`

Signs one or more regular files and writes `<file>.pqsig` for each.

- `--out-dir <D>`: Write `.pqsig` files into `<D>` instead of next to each input file.
- `--hash <ALG>`: Artifact digest algorithm: `sha384` (default) or `sha512`.
- `--name <N>`: Artifact name to sign instead of the file's basename (one input file only).
- `--repo <R>`: Source repository claim.
- `--revision <V>`: Source revision claim.
- `--tag <T>`: Release tag claim (also prints the `gh release upload` command in human output).
- `--run <U>`: CI run claim.
- `--force`: Replace existing `.pqsig` files.
- `--key-file <F>`: Load a **private signing key file** instead of `PQVCS_SIGNING_KEY` or the laptop key.
- `--profile <P>`: Require the selected signing key to have profile `default` or `strict` (or create a new laptop key with that profile if none exists).

#### `pqvcs-sign verify [OPTIONS] <FILES>...`

Verifies one or more files against pinned public Key_IDs. At least one `--key` or `--key-file` is required.

- `--key <KEY_ID>`: Pin a 96-character hex Key_ID published by the project. Repeatable.
- `--key-file <PATH>`: Load **pinned public Key_IDs** from a UTF-8 file (one 96-character hex Key_ID per line; blank lines and `#` comments ignored; at least one Key_ID required; up to 64 KiB per file). Repeatable.
- `--sig <S>`: Path to the signature file (default: `<FILE>.pqsig`; one input file only; conflicts with `--sig-dir`).
- `--sig-dir <D>`: Look for `<file>.pqsig` files in directory `<D>` instead of next to each input file (conflicts with `--sig`).
- `--digest <D>`: Also require an exact file digest as `sha384:<hex>` or `sha512:<hex>` (one input file only).
- `--profile <P>`: Require the signature to use profile `default` or `strict`.
- `--name <N>`: Signed artifact name to expect instead of the input's basename (one input file only).
- `--repo <R>`: Signed source repository claim to expect.
- `--revision <V>`: Signed source revision claim to expect.
- `--tag <T>`: Signed release tag claim to expect.
- `--run <U>`: Signed CI run claim to expect.

#### `pqvcs-sign inspect [OPTIONS] <FILE.pqsig>`

Shows what a `.pqsig` file contains without verifying its signature or trusting its claims. Accepts no subcommand-specific flags.

#### `pqvcs-sign key [OPTIONS]`

Shows the Key_ID, profile, and source that `pqvcs-sign` would sign with (creating a laptop key if none exists and `CI` is unset).

- `--key-file <F>`: Inspect a **private signing key file** instead of `PQVCS_SIGNING_KEY` or the laptop key.
- `--profile <P>`: Require the selected key to have profile `default` or `strict`.

#### `pqvcs-sign setup-ci [OPTIONS] --repo <OWNER/NAME>`

Creates a CI signing key and stores it as a GitHub Actions secret via `gh`.

- `--repo <OWNER/NAME>`: Target GitHub repository (required).
- `--secret-name <N>`: Actions secret name (default: `PQVCS_SIGNING_KEY`).
- `--profile <P>`: New key's profile: `default` (default) or `strict`.
- `--replace`: Replace an existing secret of the same name (destroys the old key for good).
- `--print-secret`: Print the private key to standard output instead of invoking `gh` (conflicts with `--json` and `-q`/`--quiet`).

#### `pqvcs-sign keygen [OPTIONS] --out <PATH>`

Writes a new CI signing key to a new file (mode `0600` on Unix; never replaces an existing file).

- `--out <PATH>`: Destination file path (required; must not already exist).
- `--profile <P>`: New key's profile: `default` (default) or `strict`.

### `--key-file` meanings

`--key-file` has two different meanings depending on the subcommand:

- **`sign --key-file <F>` and `key --key-file <F>`** load a **private signing key file** (taking precedence over `PQVCS_SIGNING_KEY` and the laptop key).
- **`verify --key-file <PATH>`** loads a **pinned public Key_ID list** (one 96-character hex Key_ID per line, ignoring blank lines and `#` comments, repeatable, up to 64 KiB per file).

### Flag-conflict and single-input rules

Violating any of these rules exits with status `2`:

- `--json` cannot be combined with `-q`/`--quiet`.
- `setup-ci --print-secret` cannot be combined with `--json` or `-q`/`--quiet`.
- `-V`/`--version` cannot be combined with a subcommand.
- `verify --sig` cannot be combined with `--sig-dir`.
- `sign --name`, `verify --name`, `verify --sig`, and `verify --digest` accept only a single input file.

## Default builds and interim builds

Source builds with default features (including `cargo install --locked --path crates/pqvcs-sign`) are **Default_Builds**: default-profile keys and signatures use the RFC 10073 algorithm ID `id-MLDSA87-ECDSA-P384-SHA512`. `pqvcs-sign --version` says `default build`.

Building from source with `--no-default-features` gives an **Interim_Build**, which lacks the ML-DSA context-string support RFC 10073 needs. Its default-profile keys and signatures use the interim ID `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`. Default_Builds verify interim signatures. An Interim_Build can't load RFC-bound keys or verify RFC 10073 signatures, and says "unsupported in this build" instead of reporting a bad signature. Interim keys and RFC keys are different keys with different Key_IDs: moving from one to the other means a new key and a new published Key_ID.

## What a signature proves, and what it doesn't

A successful `verify` means: the holder of the pinned key signed a statement that names exactly this file's digest, length and name. These limits apply:

- **Optional transparency log and timestamps.** Signatures work offline without any external service. When signing with `--tlog-url <https://...>` (or `PQVCS_TLOG_URL`), `pqvcs-sign` records the canonical `.pqsig` statement in an HTTPS transparency log and writes `<FILE>.pqsig.tlog.json`. `verify` validates the post-quantum signed checkpoint and RFC 9162 Merkle inclusion proof offline (pinning `--tlog-key` and/or `--tlog-root`), and also supports verifying bound RFC 3161 TSA timestamps (`--tsa-cert`). Without a transparency log proof or verified TSA timestamp, a signature proves which key signed, not when it signed.
- **Signatures never expire.** An old release's file and its genuine signature still verify. The name check stops a renamed file; pinning the digest, or passing `--tag`, stops an old release being served as a new one.
- **Claims are only claims.** The signing time, repository, revision, tag and CI run in a signature are written by the signer. Neither GitHub nor anyone else attests to them unless backed by OIDC attestation or a transparency log. `verify` lists `name` (always) and any metadata flags you passed (`--repo`, `--revision`, `--tag`, `--run`) under "claims checked (matched against your inputs; not attested by a third-party log)" and lists the remaining claims and signing time under "unchecked signer claims (not checked by anyone)". `inspect` checks nothing and prints all claims under "claims made by the signer (not checked by anyone)".
- **Pluggable signer backends.** In addition to local software keys (`software`, `--key-file`, `PQVCS_SIGNING_KEY`), `pqvcs-sign` supports pluggable signer backends via `--signer-backend` and `--key-uri`: OS keychain (`os-keychain`, `keychain://...`), PKCS#11 bridge (`pkcs11`, `pkcs11:...`), and HTTPS cloud KMS endpoints (`cloud-kms`, `kms://...`, `awskms://...`, `gcpkms://...`, `azurekms://...`). Software keys are not hardware-backed, and the tool does not ship native in-process HSM drivers (PKCS#11 signing delegates to an external `PQVCS_PKCS11_HELPER` executable). For software keys, the tool clears its own copies of key bytes from memory; copies held by the operating system, CI system, or cryptography library are outside its control.
- **Online/offline OIDC verification and revocation.** `verify --oidc-repo` / `--oidc-issuer` supports bounded HTTPS OIDC discovery (`/.well-known/openid-configuration` -> `jwks_uri`) with atomic local caching and automatic refresh on `kid` rotation, as well as strictly offline verification (`--offline`, `--oidc-jwks`, `PQVCS_OIDC_JWKS_FILE`). Signed revocation and rotation manifests (`pqvcs-sign key revoke` / `key rotate`) can be checked offline with `--revocation-file`.
- **File bytes only.** A signature says nothing about how a file was built (it is not build provenance), and nothing about the repository's Git history.
- **Compliance.** Neither the default composite profile nor the strict ML-DSA-87 profile is represented as CNSA 2.0 compliant. The strict profile (ML-DSA-87 alone) is also out of line with BSI and ANSSI guidance, which asks for hybrid signatures. No FIPS-validated build or cryptographic certification is offered.
- **Supported platforms and tested runners.** CI tests `pqvcs-sign` on Linux, Apple Silicon macOS (`macos-15`), and Windows, and tests the GitHub Action on Linux runners only. Preview prereleases (`v0.1.0-preview.N`) publish checksummed binaries for Linux (`x86_64-unknown-linux-gnu`), Windows (`x86_64-pc-windows-msvc`), and Apple Silicon macOS (`aarch64-apple-darwin`, ad-hoc signed and not Apple Developer notarized). Intel macOS (`x86_64-apple-darwin`) is not supported in this preview.
- **Windows key file.** On Windows the laptop key file inherits the access rules of `%LOCALAPPDATA%`; the tool sets none of its own.

## Recording signatures in a transparency log

The signed statement inside each `.pqsig` file uses the same signed-record rules as the rest of Ordinality, so a transparency log records existing signature files as they are without re-signing. Pass `--tlog-url <https://...>` (or set `PQVCS_TLOG_URL`) to `pqvcs-sign sign` to submit the canonical statement and save `<FILE>.pqsig.tlog.json` alongside `<FILE>.pqsig`. During `pqvcs-sign verify`, pass `--tlog-key <KEY_ID>` and/or `--tlog-root <HEX>` (and optionally `--tlog-proof <PATH>`) to require and verify the signed checkpoint and Merkle inclusion proof offline. When combined with `--oidc-repo` / `--oidc-issuer`, the witnessed `integrated_time_ms` proves signing occurred within the short-lived OIDC JWT validity window even after the JWT has expired.
