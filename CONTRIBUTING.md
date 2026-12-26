# Contributing to Ordinality

Thank you for your interest in contributing to Ordinality.

> **Early developer preview:** Ordinality is a local-first early developer
> preview with no server, daemon, or multi-user landing service. File formats
> are drafts and are not frozen. Do not claim FIPS validation, CNSA 2.0
> compliance, hardware-backed keys, cryptographic certification, or
> compatibility guarantees in code, documentation, or pull requests.

## Naming conventions

Use post-migration naming in all new documentation, templates, and user-facing
text: `ord`, `Ordinality`, `.ord`, `refs/ord/`, and `ord-change`. Internal
workspace crates retain their `pqvcs-*` package identifiers (`pqvcs-kernel`,
`pqvcs-keystore`, `pqvcs-cli`, `pqvcs-sign`, `pqvcs-bench`,
`pqvcs-build-firewall`).

## Reporting issues and security vulnerabilities

- **Security vulnerabilities:** Report vulnerabilities privately through GitHub
  Security Advisories by following [SECURITY.md](SECURITY.md). Do **not** open
  public issues, discussions, or pull requests for vulnerability reports.
- **Bug reports and feature requests:** Use the structured templates under
  [GitHub Issues](https://github.com/Ordinality-Labs/ordinality/issues/new/choose).
- **Preview questions and general feedback:** Use
  [GitHub Discussions](https://github.com/Ordinality-Labs/ordinality/discussions).

## Local build prerequisites

- A Rust toolchain managed by [rustup](https://rustup.rs/). The repository pins
  the exact toolchain in `rust-toolchain.toml`:
  ```console
  rustup toolchain install
  ```
- Git 2.34 or newer for Git colocation.
- Python 3 for privacy, action-pin, and automation checks.
- **Linux:** `cmake`, a C compiler (`gcc` or `clang` for `aws-lc-sys`), and Bash
  for `scripts/check.sh`.
- **Apple Silicon macOS (`aarch64-apple-darwin`):** `cmake`, Xcode Command Line
  Tools, and Bash for `scripts/check.sh`. Intel macOS (`x86_64-apple-darwin`) is
  not supported natively (use the Linux evaluation container).
- **Windows:** Visual Studio 2022 Build Tools with the **Desktop development
  with C++** workload (MSVC x64 compiler and linker) and PowerShell 7 (`pwsh`)
  for `scripts/check.ps1`.
- `cargo-deny` (required for the complete validation suite) and `cargo-nextest`
  (optional; scripts fall back to `cargo test` when absent):
  ```console
  cargo install --locked cargo-deny --version 0.22.3
  cargo install --locked cargo-nextest --version 0.9.152
  ```

**Entropy source configuration:** `.cargo/config.toml` sets
`AWS_LC_SYS_NO_JITTER_ENTROPY = "1"` (without `force = true`) so workspace and
container builds seed AWS-LC's DRBG from the OS CSPRNG plus hardware RNG
(`RDRAND` or `RNDR`) instead of running AWS-LC's unoptimized CPU jitter entropy
initialization. Ordinality ships no FIPS-validated build; override with
`AWS_LC_SYS_NO_JITTER_ENTROPY=0` in your environment if needed.

**Prebuilt local AWS-LC static prefix:** `scripts/cargo-env.sh` (sourced by
`scripts/check.sh` and `.githooks/pre-commit`) and `scripts/check.ps1`
automatically validate a prebuilt static AWS-LC prefix at
`~/.cache/aws-lc-prefix` (override the directory with `ORD_AWS_LC_PREFIX_DIR`)
against `Cargo.lock`, `Cargo.toml`, and the effective
`AWS_LC_SYS_NO_JITTER_ENTROPY` setting. When valid, they export
`AWS_LC_SYS_SYSTEM_DIR` and `AWS_LC_SYS_STATIC=1` so fresh worktrees and clean
target directories skip recompiling `aws-lc-sys` from C source. On a cache miss,
local `scripts/check.sh` and `scripts/check.ps1` runs compile `aws-lc-sys` from
source and seed `~/.cache/aws-lc-prefix` automatically from `target/debug`
artifacts. To seed the prefix manually ahead of time:

```console
python3 scripts/aws-lc-prefix.py extract --prefix ~/.cache/aws-lc-prefix --build
```

To opt out and force a source build, set `ORD_DISABLE_AWS_LC_PREFIX=1` or set
`AWS_LC_SYS_SYSTEM_DIR=""` (or a custom directory) in your environment. Setting
`AWS_LC_SYS_NO_JITTER_ENTROPY=0` also rejects a prefix built with
`AWS_LC_SYS_NO_JITTER_ENTROPY=1` and falls back to source compilation.

## Local validation entrypoints

Bare Cargo commands (`cargo check`, `cargo build`, `cargo test`) target
`[workspace].default-members` in `Cargo.toml` (the production CLI, kernel,
wire, proof, and hosted-service crate closure). Pass `--workspace` whenever
you want to compile or test all workspace members, including simulation,
qualification, adapter, benchmark, and build-firewall crates.

Before opening a pull request, run the full local validation suite for your
platform:

- **Linux/POSIX:**
  ```console
  scripts/check.sh
  ```
  Use `scripts/check.sh --compile-only` to run static checks and compilation
  without executing the full test suite, or `scripts/check.sh --worker -p <pkg>
  -E '<nextest filter>'` for targeted iteration.
- **Windows (PowerShell 7):**
  ```powershell
  pwsh scripts/check.ps1
  ```
  Pass `-Quick` for a shorter local validation loop.

### Individual guardrails

The full suite and CI enforce these checks — do not remove, weaken, or bypass
them:

```console
cargo fmt --all -- --check
cargo run -q --locked -p pqvcs-build-firewall -- .
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p pqvcs-build-firewall --all-targets --features provenance -- -D warnings
cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings
cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli-core -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --bin ord --test integration --test backend_integration -- -D warnings
cargo test --locked -p pqvcs-hosted-client --lib
cargo deny --locked --all-features check
python3 scripts/privacy-guard.py
python3 scripts/check-action-pins.py
python3 scripts/naming-guard.py --strict-baseline
python3 scripts/check-no-path-attrs.py
python3 scripts/check-wildcard-reexports.py
python3 scripts/check-file-size-ratchet.py --check-slack --slack-tolerance 100
python3 scripts/check-cli-docs-coverage.py
git diff --check
```

### Tracked Git hooks

Enable the repository's tracked Git hooks once per clone (`core.hooksPath=.githooks`)
to run `scripts/privacy-guard.py`, formatting, Clippy, and policy checks
automatically on commit and push:

```console
scripts/install-hooks.sh        # Linux/POSIX
```

```powershell
pwsh scripts/install-hooks.ps1  # Windows
```

## Commit and pull request expectations

- Base pull requests on `main`.
- Keep changes focused and well-scoped, with clear commit messages explaining
  what changed and why.
- Use an allowed Git commit author email (for example, your GitHub
  `@users.noreply.github.com` address). The `Privacy & hygiene guard` workflow
  and `scripts/privacy-guard.py` reject personal `@gmail.com` addresses, local
  home-directory paths, secrets, and `.env` files.
- Keep GitHub Actions external `uses:` references pinned to full 40-character
  commit SHAs (`python3 scripts/check-action-pins.py`).
- Fill out `.github/PULL_REQUEST_TEMPLATE.md` when opening your pull request.
- All required checks on `main` (`check (linux)`, `check (windows)`,
  `Gitleaks secret scan`, and `Privacy & hygiene guard`) must pass before merge.

## Maintainer operations

Repository administration tasks that require admin permissions (GitHub topics,
Discussions enablement, and dry-run remote branch hygiene) are documented in
[docs/github-storefront-and-branch-hygiene.md](docs/github-storefront-and-branch-hygiene.md).
