# Ordinality

[![CI check](https://github.com/Ordinality-Labs/ordinality/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/check.yml)
[![CodeQL](https://github.com/Ordinality-Labs/ordinality/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/codeql.yml)
[![Reproducible build](https://github.com/Ordinality-Labs/ordinality/actions/workflows/repro.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/repro.yml)
[![License: Apache-2.0](.github/badges/license-apache-2.0.svg)](LICENSE)

> **Early developer preview.** Ordinality is local-first preview software under
> active development—no server, no daemon, and no production hosted service.
> Checksummed `v0.1.0-preview.N` prerelease binaries (Linux `x86_64`, Windows
> `x86_64`, and ad-hoc signed Apple Silicon macOS `aarch64-apple-darwin`, not
> Apple Developer notarized) and the GHCR evaluation container are provided for
> inspecting and evaluating the implementation; this is not a numbered stable
> release, a production-readiness claim, or a compatibility promise.

Ordinality lets a team turn coding agents loose in parallel without giving up
control of Git. It sits alongside an ordinary `.git` repository—without
replacing GitHub, GitLab, or CI—and gives every accepted change a portable,
offline-verifiable proof receipt: what changed, what the agent was allowed to
touch, which rules were applied, how the merge came out, when the result was
safely written, and where it landed in Git.

If an agent steps outside its lane, Ordinality refuses the change before the
authoritative history or Git moves. Because Ordinality tracks each agent run
and its before/after state as signed operations, a bad agent run can be rolled
back in one command with `ord undo --run <run-prefix>` instead of making a
human reconstruct it from pull requests.

## Interactive walkthrough (no install required)

Explore Ordinality's core workflows in your browser before installing Rust or cloning the repository:

- **Launch hosted walkthrough:** [https://ordinality-labs.github.io/ordinality/](https://ordinality-labs.github.io/ordinality/) (step through the Core Workflow Suite, Home Workbench, How It Works, Action Log Inspector, and Try It Locally pages)
- **Run the exact same pages offline:** clone the repository and open [`docs/prototypes/index.html`](docs/prototypes/index.html) directly in a browser, or serve locally with:
  ```console
  python3 -m http.server 8765 --directory docs/prototypes
  ```

> **Static prototype notice:** The walkthrough is a self-contained static HTML/CSS/JS prototype backed by simulated local fixtures modeled on `ord` CLI output. It makes zero external network or CDN requests and is not connected to a live backend, daemon, or server.

## How it works

```mermaid
flowchart LR
    A["Parallel Coding Agents<br/>(ord agent --name ...)"] --> S["Signed Operation History<br/>& Path-Scoped Checks"]
    S -->|"In-scope change"| P["Portable Proof Bundle<br/>(ord proof create / verify)"]
    S -->|"Out-of-scope edit"| X["Refused Before<br/>History or Git Moves"]
    P --> G["Colocated Git Repo<br/>(.git via ord git sync)"]
    S -.->|"Bad agent run"| U["One-Command Rollback<br/>(ord undo --run ...)"]
    U -.-> G
```

## Quick terminal walkthrough

The excerpt below was captured directly from a compiled `ord` binary in a
disposable Git repository. It initializes Ordinality beside Git, runs a
path-scoped coding agent (`--scope "src/**"` with `--deny-path "src/secrets/**"`),
refuses an out-of-scope write to `src/secrets/key.txt` with exit code `1` and
unchanged history, creates and verifies a portable proof bundle offline, and
rolls back the accepted agent run in one command:

```console
$ export ORD="${ORD:-ordinality}"   # or path to target/release-dist/ord
$ "$ORD" init
initialized ord repository at /tmp/ord-demo.TVKCTB/repo
  git colocation: active
  signing profile: default
  device key: 7f05f2e8812c
  tracked files: 0
next: ord status, ord save -m "<message>", ord verify
$ "$ORD" agent --name coder --scope "src/**" --deny-path "src/secrets/**" -- sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b }\n" > src/lib.rs && "$ORD" save -m "add helper"'
saved xqxyoqxz (1 added, 0 modified, 0 deleted): add helper
proof /tmp/ord-demo.TVKCTB/repo/.ord/objects/sha384/4a/19b6afe6362f4fe6384039921ea710f33d22c42b839a9e5e9917a020b15a457ba88a0e158009f5f42f5619ff8ef6e1
$ "$ORD" agent --name coder --scope "src/**" --deny-path "src/secrets/**" -- sh -c 'mkdir -p src/secrets && printf "top-secret\n" > src/secrets/key.txt && "$ORD" save -m "leak secret"'; echo "exit=$?"
ord: path(s) out of delegation scope: src/secrets/key.txt (allowed: src/**; denied: src/secrets/**)
hint: run 'ord restore src/secrets/key.txt'
exit=1
$ "$ORD" restore src/secrets/key.txt
restored src/secrets/key.txt
$ printf 'release notes\n' > NOTES.md && "$ORD" proof create -m "add notes" --output notes.ocp
proof /tmp/ord-demo.TVKCTB/repo/notes.ocp
$ "$ORD" proof verify --repo . notes.ocp
proof accepted
$ "$ORD" agent list
2c87e580  failed(1)  2026-12-26T15:49:53Z  2026-12-26T15:49:53Z  0s       2 ops  local:coder  sh -c 'mkdir -p src/secrets && printf "top-secret\\n" > src/secrets/k...
f7a21458  ended      2026-12-26T15:49:53Z  2026-12-26T15:49:53Z  0s       5 ops  local:coder  sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b ...
$ "$ORD" undo --run f7a21458 --yes
remove src/lib.rs
1 path to undo: 0 revert, 1 remove, 0 restore, 0 conflict
undid agent run f7a2145894f13b81d18e8ab9a4331381
```

For reusable guardrail profiles (`agent.profile.<name>.*`), parallel agent runs
with linked workspaces (`ord workspace`), and coding-tool wrapper patterns, see
the [Agent workflows and parallel workspaces guide](docs/guides/agent-workflows.md).

Want to see the full positive and negative path—including an out-of-scope agent
refusal with zero Git mutations and network-isolated proof verification? Run
the automated five-minute demo in [`scripts/m5-demo-contract.sh`](scripts/m5-demo-contract.sh)
and follow the walkthrough in [`docs/guides/five-minute-demo.md`](docs/guides/five-minute-demo.md):

```console
cargo build --locked -p pqvcs-cli
bash scripts/m5-demo-contract.sh --ord target/debug/ord
```

## How Ordinality compares

Ordinality is designed to colocate with your existing Git workflow rather than
replace Git, your forge, or your artifact-signing pipeline.

| Capability | Ordinality (`ord`) | Git | Jujutsu (`jj`) | Sigstore |
| --- | --- | --- | --- | --- |
| **Colocates beside `.git`** | Yes (`ord init` / `ord git colocate`) without replacing GitHub, GitLab, or CI | Native `.git` repository | Yes (colocated `.jj` + `.git`) | No (artifact & identity signing, not a VCS) |
| **Signed operation history** | Every operation is signed and append-only in the local trust kernel | Optional per-commit GPG/SSH signatures; no signed operation log | Operation log for undo, not cryptographically signed | Signs build artifacts/attestations, not VCS operations |
| **Agent-run rollback** | Built-in per-run tracking and `ord undo --run <prefix>` | Manual `git revert` / `git reset` across commits | Operation undo (`jj op undo`), no per-agent-run scope | Not applicable |
| **Offline proof receipts** | Portable `.ocp` bundles verified offline without repo or network access | No portable authorization/merge/durability receipt | No portable proof receipt | Online Rekor transparency log by default (offline bundles require separate setup) |

## Install prebuilt binaries

Tagged GitHub Releases publish prebuilt `ord` and `pqvcs-sign` archives for
Linux (`x86_64-unknown-linux-gnu`), Windows (`x86_64-pc-windows-msvc`), and
Apple Silicon macOS (`aarch64-apple-darwin`) along with `SHA256SUMS` and GitHub
build provenance attestations (`actions/attest-build-provenance`). Installing a
prebuilt release does not require Rust `1.100.1`, CMake, Xcode Command Line
Tools, or Visual Studio C++ Build Tools.

### Homebrew (Apple Silicon macOS and Linux `x86_64`)

```console
brew tap Ordinality-Labs/tap
brew install ordinality
ordinality version --json
```

The Homebrew formula (`packaging/homebrew/ordinality.rb.tmpl`, rendered
automatically on each tagged release) installs `ord`, the collision-free
`ordinality` symlink, and `pqvcs-sign`.

### Collision-aware installer scripts (Linux, Apple Silicon macOS, and Windows)

`ord` is a short name that may already be used by unrelated software. The
installers download the matching GitHub Release archive, verify its SHA-256
digest against `SHA256SUMS`, validate `ord version --json`, and refuse to
overwrite or shadow an unrelated `ord` on `PATH`. Pass `--alias-only` /
`-AliasOnly` to install only the explicit `ordinality` command, `--version TAG`
/ `-Version TAG` to pin a release, or `--upgrade` / `-Upgrade` to upgrade an
existing Ordinality install.

On Linux and Apple Silicon macOS:

```console
scripts/install-ord.sh --alias-only
ordinality version --json
```

On Windows (PowerShell 7):

```powershell
pwsh scripts/install-ord.ps1 -AliasOnly
ordinality version --json
```

`scripts/install-ord.ps1` installs into `%LOCALAPPDATA%\Ordinality\bin` by
default (override with `-Prefix DIR`), supports `-Version TAG`, `-Bin PATH`,
`-FromSource`, and `-Upgrade`, verifies SHA-256 digests and binary identity
through `ord version --json`, and refuses to overwrite or shadow an unrelated
`ord` on `PATH`. If `%LOCALAPPDATA%\Ordinality\bin` is not yet on your `PATH`,
add it or invoke the installed binary by its full path.

### Verify release provenance

Every tagged release includes `SHA256SUMS` and GitHub build provenance
attestations. To verify a downloaded archive independently:

```console
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify ord-<tag>-<target>.tar.gz --repo Ordinality-Labs/ordinality
```

## Evaluate in a container

If you prefer an isolated Linux environment without installing anything locally
(or if you are on Intel macOS, which is not supported natively), pull and run
the published Linux evaluation container from GHCR (no repository clone
required):

```console
docker run --rm ghcr.io/ordinality-labs/ordinality:preview ord version --json
docker run --rm --network=none ghcr.io/ordinality-labs/ordinality:preview ord-demo
docker run --rm -it ghcr.io/ordinality-labs/ordinality:preview
```

You can also pin a specific preview tag (such as
`ghcr.io/ordinality-labs/ordinality:v0.1.0-preview.1`) or build the container
locally from the repository root with `docker build -t ordinality-eval .`.

For native Linux (`x86_64`), Windows (`x86_64`), and Apple Silicon macOS
(`aarch64-apple-darwin`) evaluation without a local Rust toolchain, download
the platform archive and `SHA256SUMS.txt` from the latest `v0.1.0-preview.N`
GitHub Prerelease on
[`Ordinality-Labs/ordinality/releases`](https://github.com/Ordinality-Labs/ordinality/releases)
and verify the checksum before running `ord` or `pqvcs-sign`. Apple Silicon
macOS preview binaries are ad-hoc signed and not Apple Developer notarized;
Intel macOS (`x86_64-apple-darwin`) is not supported natively.

The container builds `pqvcs-cli` and `pqvcs-sign` with the pinned Rust 1.100.1
toolchain and includes `ord`, `ordinality`, `pqvcs-sign`, `ord-demo`, `git`,
`bash`, and `python3` ready for the disposable-repository quickstart. The
bundled `ord-demo` wrapper runs the five-minute proof demo under
`/opt/ordinality`; pass `--network=none` so Step 6's offline verification
succeeds cleanly when container seccomp restricts `unshare`. VS Code Dev
Containers and GitHub Codespaces users can also open the repository directly
using `.devcontainer/devcontainer.json` and run `bash scripts/m5-demo-contract.sh`
immediately—`/usr/local/bin/ord` is already on `PATH` (if container seccomp
restricts `unshare`, run with `--network=none` or `--offline-runner`).

## Build from source

Use a local source build when contributing, evaluating unreleased commits, or
running on a platform without a prebuilt release archive.

Prerequisites:

- A Rust toolchain managed by [rustup](https://rustup.rs/). The repository
  pins Rust 1.100.1 in `rust-toolchain.toml` and rustup uses that pin.
- Git 2.34 or newer for Git colocation.
- Python 3 (`python3` or `python`) for the Linux quickstart JSON parsing,
  local validation scripts, and tracked Git hooks.
- On Linux and Apple Silicon macOS, `cmake`, a C compiler (for example, `gcc`
  or `clang`, required to build `aws-lc-sys`), and Bash (plus Xcode Command
  Line Tools on macOS) for source builds, `scripts/install-ord.sh`, and
  `scripts/check.sh`.
- On native Windows, Visual Studio 2022 Build Tools with the **Desktop
  development with C++** workload, including the MSVC x64 compiler and linker,
  plus PowerShell 7 (`pwsh`) for `scripts/install-ord.ps1` and
  `scripts/check.ps1`.
- `cargo-deny` for the complete validation script. `cargo-nextest` is used
  when installed; the scripts fall back to `cargo test` when it is absent.

Build the two command-line tools:

```console
rustup toolchain install
cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign
```

The binaries are then:

```text
target/release-dist/ord              # Linux / macOS
target/release-dist/pqvcs-sign       # Linux / macOS
target\release-dist\ord.exe          # Windows
target\release-dist\pqvcs-sign.exe   # Windows
```

**Entropy source configuration:** `.cargo/config.toml` sets
`AWS_LC_SYS_NO_JITTER_ENTROPY = "1"` for workspace and container builds (including
`cargo build`, `cargo test`, `scripts/install-ord.sh`, `scripts/install-ord.ps1`,
`scripts/repro-record.ps1`, and `Dockerfile`). Because Ordinality ships no
FIPS-validated build, disabling `aws-lc-sys`'s unoptimized CPU jitter entropy
module removes its 60-83 ms cold-start stall and seeds AWS-LC's DRBG directly
from the OS CSPRNG plus hardware RNG (`RDRAND` on x86-64 or `RNDR` on AArch64).
The setting omits `force = true`, so callers can override it with
`AWS_LC_SYS_NO_JITTER_ENTROPY=0` in their environment if needed.

To build and install from local source with the collision-aware installer, pass
`--from-source` (or `-FromSource` on PowerShell), or pass `--bin PATH` /
`-Bin PATH` to install an already-built binary:

On Linux / macOS:

```console
scripts/install-ord.sh --bin target/release-dist/ord --alias-only
# or build and install in one step with: scripts/install-ord.sh --from-source --alias-only
ordinality version --json
```

On native Windows (PowerShell 7):

```powershell
pwsh scripts/install-ord.ps1 -Bin target\release-dist\ord.exe -AliasOnly
# or build and install in one step with: pwsh scripts/install-ord.ps1 -FromSource -AliasOnly
ordinality version --json
```

Pass `--with-sign` (Linux / macOS) or `-WithSign` (Windows) to also install
`pqvcs-sign` alongside `ordinality` (or override its source path with
`--sign-bin PATH` / `-SignBin PATH`). `scripts/install-ord.ps1` installs into
`%LOCALAPPDATA%\Ordinality\bin` by default (override with `-Prefix DIR`),
supports `-Bin PATH`, `-FromSource`, `-Version TAG`, `-WithSign`, `-SignBin PATH`,
and `-Upgrade`, verifies binary identity through `ord version --json` (and
`pqvcs-sign --version --json`), warns if the install directory is not on `PATH`,
and refuses to overwrite or shadow an unrelated `ord` on `PATH`. If the install
directory is not yet on your `PATH`, add it or invoke the installed binary by its
full path.

Run the complete local validation suite on Linux with:

```console
cargo install --locked cargo-deny --version 0.22.3      # once, if not already installed
cargo install --locked cargo-nextest --version 0.9.152   # optional but recommended
scripts/check.sh
```

On Windows, run:

```powershell
pwsh scripts/check.ps1
```

Add `-Quick` to the Windows command for a shorter validation loop.

Enable the repository's tracked Git hooks once per clone (`.githooks/pre-commit`
and `.githooks/pre-push`). Both hooks always run `scripts/privacy-guard.py`
and path-scope Rust, dependency, workflow, and automation checks via
`scripts/ci-scope.sh`—running formatting, build-firewall, Clippy, `cargo-deny`,
action-pin, and automation checks on commit, and the matching checks plus
targeted worker checks (`scripts/check.sh --worker` or
`pwsh scripts/check.ps1 -Worker` with `PROPTEST_CASES=16`) on push when Rust
paths change (set `ORD_FULL_PREPUSH=1` to run the full validation suite):

```console
scripts/install-hooks.sh        # Linux
```

```powershell
pwsh scripts/install-hooks.ps1  # Windows
```

## Command reference

The `ord` CLI ships 46 local commands covering everyday version control,
history editing, agent attribution, portable proofs, and Git colocation.

### Repository and everyday workflow

| Command | Description |
| --- | --- |
| `ord init` | Create an Ordinality repository in the current or target directory (colocated with Git by default, or standalone with `--no-git`). |
| `ord clone` | Clone a Git repository and initialize Ordinality colocation in one step (supports `--branch`, `--depth`, `--recursive`, and `--json`). |
| `ord pull` | Fetch from a Git remote and integrate upstream changes into the current branch (`--ff-only` by default, or `--rebase` / `--merge`, plus `--dry-run` and `--json`). |
| `ord workspace` | Manage linked working copies sharing one `.ord` object store and signed operation log (`add`, `list`, `forget`, `update-stale`). |
| `ord status` | Show what changed in the working copy. |
| `ord diff` | Show line-level changes in the working copy or between revisions. |
| `ord save` | Describe the current change and start a new one (supports `--amend` and path-scoped saves). |
| `ord branch` | Create, list, move, or delete signed branches synced with colocated Git `refs/heads/*` (`list`, `create`, `set`, `delete`); also aliased as `ord bookmark`. |
| `ord switch` | Switch the working copy and local `.ord/head` to a branch or detached revision, syncing colocated Git `HEAD` (alias `checkout`). |
| `ord stash` | Save, list, reapply, or drop uncommitted working-copy changes as signed stashes (`push`, `list`, `pop`, `drop`). |
| `ord tag` | Create, list, or delete lightweight tags synced with colocated Git `refs/tags/*` (`list`, `set`, `delete`). |
| `ord restore` | Take files back from another revision. |
| `ord shelve` | Park and reapply uncommitted working-copy edits as named local shelves (`push`, `list`, `show`, `apply`, `pop`, `drop`). |
| `ord apply` | Apply unified diff patches to the working copy. |
| `ord undo` | Take back the last operation—or an entire agent run via `ord undo --run <prefix>`—files included. |
| `ord redo` | Redo the last undone operation, files included. |
| `ord gc` | Pack loose objects into compressed packfiles and clean up stale files. |
| `ord doctor` | Inspect stranded local work, interrupted operations, and stale locks (read-only). |
| `ord config` | Inspect or update repository configuration and preferences (`list`, `get`, `set`, `unset`, `path`). |
| `ord version` | Identify this Ordinality binary (supports `--json`). |
| `ord completions` | Generate shell completion scripts for `bash`, `zsh`, `fish`, or `powershell`. |
| `ord bugreport` | Generate a sanitized diagnostic bundle for bug reports (read-only). |

### History editing and conflict resolution

| Command | Description |
| --- | --- |
| `ord describe` | Update the description of a revision. |
| `ord squash` | Fold changes from one revision into another. |
| `ord split` | Partition a revision into two sequential revisions by path. |
| `ord abandon` | Remove revisions from the active history and reparent their children. |
| `ord rebase` | Rebase revisions onto a new destination, preserving conflicts. |
| `ord merge` | Merge two or more revisions into a multi-parent change. |
| `ord duplicate` | Copy revisions with new Change IDs, optionally onto a new destination. |
| `ord resolve` | Inspect and resolve working-copy conflicts. |

### Agent control, proofs, and verification

| Command | Description |
| --- | --- |
| `ord agent` | Run a command (such as a coding agent) under its own delegated key, or inspect and manage recorded runs (`list`, `show`, `diff`, `policy`, `close`). |
| `ord proof` | Create, warrant, verify, protect, or inspect portable proof bundles (`create`, `warrant`, `verify`, `protect`, `show`). |
| `ord verify` | Verify the entire repository history and Git bridge records offline. |
| `ord provenance` | Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline). |
| `ord who` | Show this computer's device key, or who changed a path. |
| `ord key` | Export, list, label, and manage local trust for signer keys (`export`, `list`, `label`, `trust`, `untrust`). |

### Inspection and Git colocation

| Command | Description |
| --- | --- |
| `ord show` | Inspect one revision's metadata, optional file stats, and unified patch (defaults to `@`). |
| `ord range-diff` | Compare two revision ranges or a revision against its predecessor using `Change_ID`s. |
| `ord log` | List revisions or signed operations. |
| `ord evolog` | Trace how a change evolved across rewrites (`save`, `restore`, `rebase`). |
| `ord op` | Inspect signed operations, compare repository views between operations, and restore prior views (`log`, `show`, `diff`, `restore`). |
| `ord file` | Inspect files at any revision without modifying the working copy (`annotate`, `show`, `list`, `search`). |
| `ord blame` | Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`). |
| `ord bisect` | Binary-search revision history with local-only state and offline signer/run attribution (`start`, `good`, `bad`, `skip`, `run`, `status`, `reset`). |
| `ord git` | Set up, sync, or bridge a colocated Git repository (`colocate`, `sync`, `clone`, `fetch`, `pull`, `push`, `lfs`, `submodule`, `mapping`, and drift handling). |
| `ord pr` | List, view, create (single or stacked with optional verified `.ocp` proof receipts), review, or merge pull or merge requests on GitHub or GitLab via `gh`/`glab` (`list`, `view`, `create`, `review`, `merge`). |

> **Experimental preview commands (hidden from default `ord --help`):**
> `ord hosted` (strictly local, offline enrollment pins, signed policies, and sync gates; never contacts a remote server) and `ord rehearse` (read-only candidate integration rehearsal; unstable command name pending product decision D5) remain available for opted-in evaluation and qualification. Run `ord hosted --help` or `ord rehearse --help` to inspect their subcommands.

## Important limitations

- The default `ord` preview has no server, daemon, network sync, multi-user
  landing service, or numbered release. Optional hosted-service binaries in the
  source tree remain synthetic, local-only qualification artifacts, not a
  production service or release.
- The file formats are drafts and are not frozen; do not rely on forward or
  backward compatibility yet.
- Git author and committer identities are unverified claims inside Git commit
  bytes. Ordinality verification covers the signed Ordinality operations and
  the Git bridge mapping; it does not authenticate arbitrary Git metadata.
- Agent attribution is cooperative within the local user account. Device keys
  are software keys protected by filesystem permissions and disk encryption,
  not hardware-backed keys.
- `pqvcs-sign` supports pluggable signer backends (software keys, OS keychain,
  PKCS#11 HSM, cloud KMS), online/offline OIDC JWKS verification, signed
  revocation manifests (`--revocation-file`), RFC 3161 TSA verification
  (`--tsa-cert`), and opt-in transparency log proofs (`--tlog-url` /
  `--tlog-key`); no hosted public transparency log service is operated by
  default in this preview.
- Neither the default composite profile nor the strict ML-DSA-87 profile is
  represented as CNSA 2.0 compliant, and no FIPS-validated build or
  cryptographic certification is offered.
- Native source builds are validated in CI on Linux (`x86_64`), Windows
  (`x86_64`), and Apple Silicon macOS (`aarch64-apple-darwin`, `macos-15`).
  Tagged releases publish prebuilt `ord` and `pqvcs-sign` archives for Linux
  (`x86_64`), Windows (`x86_64`), and Apple Silicon macOS
  (`aarch64-apple-darwin`), plus a `SHA256SUMS` manifest and GitHub build
  provenance attestations. Intel macOS (`x86_64-apple-darwin`) and Apple
  Developer notarization are not supported in the initial release milestone;
  crates.io publication (`publish = false`) and GitHub Marketplace listings
  remain out of scope.
- Preview prereleases (`v0.1.0-preview.N`) and the GHCR evaluation container
  are early developer previews only; no numbered stable release, crates.io
  package, GitHub Marketplace listing, or production migration path is offered.

## Disposable-repository quickstart

### Five-minute agent-proof demo

Run the automated five-minute Ordinality Proof demo in one command—either in
Docker without installing Rust locally, or from a source checkout after
building `ord` with `cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign`
(requires Python 3):

```console
# Docker (no local Rust toolchain required)
docker build -t ordinality-eval .
docker run --rm --network=none ordinality-eval ord-demo
```

```bash
# Linux / GitHub Codespaces / VS Code Dev Containers
bash scripts/m5-demo-contract.sh
```

```powershell
# Native Windows PowerShell (auto-wires scripts/m7-offline.py for Step 6)
pwsh scripts/m5-demo-contract.ps1
```

The runner selects `ord` in precedence order: `--ord <path>`, `ORD_BIN`,
`target/release-dist/ord` (or `target\release-dist\ord.exe` on Windows),
`target/release/ord` (or `target\release\ord.exe` on Windows),
`target/debug/ord`, and finally `ord` on `PATH` (such as `/usr/local/bin/ord`
in Docker and Codespaces). On Linux, Step 6 isolates verification via `unshare`
or verifies a `--network=none` container automatically; on Windows,
`scripts/m5-demo-contract.ps1` automatically configures `scripts/m7-offline.py run`
(Windows Sandbox or a zero-network AppContainer) when neither
`--offline-runner` nor `ORD_M5_OFFLINE_RUNNER` is provided. It runs entirely
locally in a temporary Git-colocated repository with disposable software keys,
draft file formats, and no server or daemon—exercising an in-scope agent change
with a portable proof receipt, an out-of-scope refusal (`ERR_ACW_SCOPE`) with
zero durable or Git mutations, and offline copied-bundle verification. See
[`docs/guides/five-minute-demo.md`](docs/guides/five-minute-demo.md) for the
step-by-step walkthrough and archive options.

### Linux shell

The following Linux shell session uses a temporary directory, a temporary
Ordinality device key, and a disposable signing key. It does not write to your
normal Ordinality or signing key stores.

```bash
# Build first, from the repository root.
cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign

ORD="$PWD/target/release-dist/ord"
PQSIGN="$PWD/target/release-dist/pqvcs-sign"
DEMO="$(mktemp -d)"
export PQVCS_KEY_DIR="$DEMO/ord-keys"

mkdir "$DEMO/repo"
cd "$DEMO/repo"
git init -q -b main
git config user.name "Preview Tester"
git config user.email "preview@example.invalid"

printf 'first draft\n' > notes.txt
"$ORD" init
"$ORD" status
"$ORD" save -m "first signed change"
"$ORD" verify

# The saved revision is visible as an ordinary Git commit.
git log --oneline -1

# A Git-side edit is imported into the signed history on the next sync.
printf 'edited through git\n' >> notes.txt
git add notes.txt
git commit -q -m "git-side edit"
"$ORD" git sync
"$ORD" git mapping --json

# Sign and verify a release-like file with a disposable key.
printf 'release bytes\n' > artifact.txt
KEY_ID="$("$PQSIGN" keygen --out preview-key --json | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["key_id"])')"
"$PQSIGN" sign --key-file preview-key --tag v0.0-preview artifact.txt
"$PQSIGN" verify artifact.txt --key "$KEY_ID" --tag v0.0-preview

# Dispose of the repository and every disposable key created above.
cd /
rm -rf "$DEMO"
```

### Native Windows PowerShell

The following PowerShell 7 (`pwsh`) session uses a temporary directory and a
temporary Ordinality device key. It exercises `ord.exe` both standalone
(`--no-git`) and colocated with Git, then verifies the signed history. It does
not write to your normal Ordinality key store.

```powershell
# Build first, from the repository root.
cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign

$RepoRoot = (Get-Location).Path
$Ord = Join-Path $RepoRoot 'target\release-dist\ord.exe'
$PqSign = Join-Path $RepoRoot 'target\release-dist\pqvcs-sign.exe'
$Demo = Join-Path $env:TEMP ("ord-preview-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Demo | Out-Null
$env:PQVCS_KEY_DIR = Join-Path $Demo 'ord-keys'

# Standalone evaluation without the Git bridge.
$Standalone = Join-Path $Demo 'standalone'
New-Item -ItemType Directory -Path $Standalone | Out-Null
Set-Location $Standalone
& $Ord init --no-git
Set-Content notes.txt "standalone draft`n"
& $Ord status
& $Ord save -m 'standalone signed change'
& $Ord verify

# Colocated evaluation beside a real Git repository.
$Repo = Join-Path $Demo 'repo'
New-Item -ItemType Directory -Path $Repo | Out-Null
Set-Location $Repo
git init -q -b main
git config user.name 'Preview Tester'
git config user.email 'preview@example.invalid'
& $Ord init
Set-Content notes.txt "first draft`n"
& $Ord status
& $Ord save -m 'first signed change'
& $Ord verify
git log --oneline -1

# Sign and verify a release-like file with a disposable key.
Set-Content artifact.txt "release bytes`n"
$KeyId = (& $PqSign keygen --out preview-key --json | ConvertFrom-Json).data.key_id
& $PqSign sign --key-file preview-key --tag v0.0-preview artifact.txt
& $PqSign verify artifact.txt --key $KeyId --tag v0.0-preview

# Dispose of the repository and every disposable key created above.
Set-Location $env:TEMP
Remove-Item -Recurse -Force $Demo
Remove-Item Env:PQVCS_KEY_DIR
```

For installation-independent evaluation, prefer invoking binaries by their
full build paths as shown. If another `ord` exists on `PATH`, do not replace
it; use `ordinality` (via `scripts/install-ord.sh --alias-only` on POSIX or
`pwsh scripts/install-ord.ps1 -AliasOnly` on Windows) or the exact binary path.

## Technical architecture

Ordinality's trust kernel (`pqvcs-kernel`) writes canonical objects, chunked
blobs, signed records, operation logs, and Merkle proofs, then verifies the
resulting history offline against byte-exact golden vectors.

- **Signature profiles:** The current default signature profile combines
  ML-DSA-87 with ECDSA P-384 using the RFC 10073 composite algorithm
  identifier; a strict ML-DSA-87-only profile is also implemented. These are
  implementation facts, not cryptographic certification or compliance claims.
- **Git colocation bridge:** The bridge imports Git-side commits and exports
  saved Ordinality revisions as ordinary Git commits, keeping signed bridge
  records verifiable alongside `.git` so existing Git tools, IDEs, hooks, and
  local workflows inspect the same working copy.
- **Standalone artifact signing (`pqvcs-sign`):** Generates and uses software
  signing keys for artifact signing, signature inspection, pinned-key
  verification, CI secret setup, and a source-available composite GitHub Action
  under `actions/sign`.
- **Kernel benchmarks (`pqvcs-bench`):** A benchmark harness used during kernel
  development.
- **Synthetic hosted-transport qualification binaries:** The source tree also
  contains optional `pqvcs-hosted-service` service, adapter, and daemon
  binaries (`pqvcs-hosted-service`, including its `daemon backup-custody`,
  `daemon telemetry-server`, and `daemon witness-operator` subcommands, plus
  `pqvcs-m8-production-service` and `pqvcs-m8-production-adapter`) for
  synthetic, local-only hosted-transport qualification. They are not part of the
  default `ord` preview or a production service, and no external tenant data is
  in scope.

> Ordinality uses `.ord`, `refs/ord/`, and `ord-change` for its repository
> layout, Git bridge refs, and commit headers. The internal `pqvcs-*` crate and
> package names are intentionally preserved workspace identifiers.

## Technical documentation

Browse the [documentation hub](docs/README.md) for a topic-indexed guide to all
user documentation, draft format specifications, and archived engineering
directories, or jump directly to a guide below:

- [Five-minute proof demo guide](docs/guides/five-minute-demo.md)
- [Agent workflows and parallel workspaces guide](docs/guides/agent-workflows.md)
- [Local CLI user guide](docs/m2/README.md)
- [Git colocation user guide](docs/m3/README.md)
- [Revision integration and conflict resolution guide](docs/guides/integration-and-conflicts.md)
- [Local proof bundles and offline hosted controls guide](docs/guides/proofs-and-hosted.md)
- [Signing CLI user guide](docs/onramp/README.md)
- [Core file-format specification](docs/format-spec/README.md)
- [Local history formats](docs/m2/format.md)
- [Git bridge formats](docs/m3/format.md)
- [Signing artifact and key formats](docs/onramp/format.md)
- [GitHub Action: `pqvcs-sign`](actions/sign/README.md)
- [GitHub Action: `verify-proof`](actions/verify-proof/README.md)
- [Isolated Sentry telemetry sidecar](sidecars/sentry-telemetry/README.md)

The golden test vectors under `crates/pqvcs-kernel/vectors/` are part of the
format evidence. Private keys appearing in those vectors or fixtures are
published test keys only; never use them for real signatures.

## Repository layout

The Cargo workspace contains 34 crates under `crates/`:

- **Core, keystore, signing, and benchmarks:** `crates/pqvcs-kernel` (trust
  kernel and golden format vectors), `crates/pqvcs-keystore` (software key-file
  storage rules), `crates/pqvcs-sign` (the signing CLI), and
  `crates/pqvcs-bench` (benchmark harness)
- **Local `ord` CLI and Git bridge:** `crates/pqvcs-cli` (`ord` binary and
  command orchestration), `crates/pqvcs-cli-core` (shared repo, revset, ops,
  and working-copy models), `crates/pqvcs-cli-wc` (working-copy checkout,
  scanner, and 3-way merge), and `crates/pqvcs-cli-git` (colocated Git bridge
  and hooks)
- **Wire codecs and synthetic hosted-transport crates:** `crates/pqvcs-wire`
  (sans-I/O wire, policy, and proof-bundle codecs),
  `crates/pqvcs-hosted-client` (standalone mTLS client transport),
  `crates/pqvcs-hosted-net` (mTLS 1.3 transport layer),
  `crates/pqvcs-hosted-store` (fenced PostgreSQL store and custody adapters),
  `crates/pqvcs-hosted-service`, `crates/pqvcs-m8-production-service`, and
  `crates/pqvcs-m8-production-adapter` (synthetic, local-only qualification
  service and adapter binaries)
- **Sans-I/O server domain and simulation crates:**
  `crates/pqvcs-server-foundation`, `crates/pqvcs-server-error`,
  `crates/pqvcs-server-admission`, `crates/pqvcs-server-concealment`,
  `crates/pqvcs-server-governance`, `crates/pqvcs-server-hosted`,
  `crates/pqvcs-server-identity`, `crates/pqvcs-server-ops`,
  `crates/pqvcs-server-proofs`, `crates/pqvcs-server-qualification`, and
  `crates/pqvcs-server-sim`
- **Build firewall, qualification, and test-adapter crates:**
  `crates/pqvcs-build-firewall`, `crates/pqvcs-dev-feature-unify`,
  `crates/pqvcs-wire-test-support`, `crates/pqvcs-test-git-shim`,
  `crates/pqvcs-nextest-adapter-common`, `crates/pqvcs-e5-test-adapter`,
  `crates/pqvcs-feature-qualification-adapter`, and
  `crates/pqvcs-evidence-gate-adapter`
- `docs`: public user and format documentation
- `actions/sign`: source-available composite GitHub Action for signing release
  assets with `pqvcs-sign`
- `actions/verify-proof`: source-available composite GitHub Action for offline
  `.ocp` proof bundle verification with `ord proof verify`
- `scripts`: build, validation, installation, and notice-maintenance scripts

## License and security reports

Ordinality is licensed under the Apache License, Version 2.0; see
[LICENSE](LICENSE). Third-party package notices are in [NOTICE](NOTICE).

See [CONTRIBUTING.md](CONTRIBUTING.md) for local build prerequisites,
validation checks, and pull request guidelines.

Report vulnerabilities privately through the instructions in
[SECURITY.md](SECURITY.md). Do not open public issues, discussions, or pull
requests for vulnerability reports.

Project repository: <https://github.com/Ordinality-Labs/ordinality>
